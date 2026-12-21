"""Single ARM64 sysinfo observation for the original managed worker at startup."""
import json
import os
import re

from . import pi_core_node_source_observer as node, pi_core_task_capget_profile as profile
from . import pi_core_task_owner_roles as roles
from .oci_worker_protocol import canonical_json
from .pi_core_state_admission import _need, _same
from .pi_core_task_worker_limits import _complete as _limits_complete


SCHEMA = "aragorn/static-task-node-source-observation/v8"
_STACK = re.compile(rb"([0-9a-f]{1,16})-([0-9a-f]{1,16}) rw-p 0{8,16} 00:00 0 +\[stack\]")


def _request(rows, event):
    """Bind to the exact pinned libuv frames, not a generic sysinfo allowance."""
    pid = event["pid"]
    _need(not any(r["kind"] in {"READ_ENTER", "CHALLENGE", "WORKER_SYSINFO_ENTER", "WORKER_SYSINFO_EXIT"}
                  for r in rows), "sysinfo outside startup or repeated")
    _limits_complete(rows)
    high = next(r for r in reversed(rows) if r["kind"] == "WORKER_LIMIT_EXIT")
    member = rows[high["membership_seq"]-1]
    opened = rows[member["open_seq"]-1]
    address = event["args"][0]
    _need(high["name"] == "memory.high" and member["kind"] == "SELF_CGROUP_EXIT"
          and opened["kind"] == "STOP" and opened["op"] == "ENTRY" and opened["syscall"] == 56
          and opened["pid"] == member["pid"] == high["pid"] == pid
          and type(address) is int and address == high["address"]+5048 and address % 16 == 0,
          "wrong sysinfo frame")
    # The pinned Node image uses two fixed literals. Only their relative
    # addresses are known from the stops; this does not attest pathname bytes.
    path = opened["args"][1] - 768
    limit = high["address"] - 88
    stops = [r for r in rows[high["seq"]:] if r["kind"] == "STOP" and r["pid"] == pid]
    _need(len(stops) == 8, "unexpected sysinfo origin")
    for i, (nr, args, result) in enumerate(((57, [high["fd"]], 0),
                                             (261, [0, 9, 0, limit], 0),
                                             (261, [0, 2, 0, limit], 0),
                                             (56, [2**64-100, path, 524288], -2))):
        start, end = stops[2*i:2*i+2]
        _need(start["start_ticks"] == end["start_ticks"] == event["start_ticks"]
              and start["event"] == end["event"] == 0 and start["op"] == "ENTRY"
              and start["syscall"] == nr and start["args"][:len(args)] == args
              and end["op"] == "EXIT" and end["is_error"] is (result < 0)
              and end["result"] == result and 0 < path < 1 << 63, "wrong sysinfo preamble")
    return high, address


def _frame(owned, high, address, deadline):
    data = roles.kernel._read(owned._proc, "maps", 1 << 20, owned._mount, deadline)
    stack = [r for r in data.splitlines() if r.endswith(b" [stack]")]
    _need(len(stack) == 1 and len(stack[0]) <= 256, "ambiguous sysinfo stack")
    match = _STACK.fullmatch(stack[0])
    _need(match and stack[0].decode("ascii") == high["buffer_map"], "different sysinfo stack")
    low, top = (int(x, 16) for x in match.groups())
    _need(0 < low <= address < address + 112 <= top < 2**63 and not (low | top) % 4096,
          "sysinfo outside private stack")
    pages, size = os.sysconf("SC_PHYS_PAGES"), os.sysconf("SC_PAGE_SIZE")
    _need(pages > 0 and size in {4096, 16384, 65536} and pages * size < 2**64,
          "guest physical memory unknown")
    return dict(buffer_map=high["buffer_map"], expected_bytes=pages*size)


class WorkerSysinfo:
    """Only routed from the signed projection's existing refusal boundary."""

    def _sysinfo(self, event, deadline):
        _need(getattr(profile, "WORKER_SYSINFO_SCHEMA", None) == SCHEMA
              and self._held.capget_profile_digest == profile.PROFILE_DIGEST, "no pinned sysinfo profile")
        self._affinity_held(event, deadline)
        pid = self.owned.pid
        task = self.tasks[pid]
        _need(task["call"] is None and event["op"] == "ENTRY" and event["syscall"] == 179,
              "wrong sysinfo stop")
        high, address = _request(self.observer._events[:event["seq"]-1], event)
        task["entry_seen"] = True
        call = task["call"] = dict(nr=179, args=event["args"], seq=event["seq"])
        self._barrier(deadline)
        before = _frame(self.owned, high, address, deadline)
        self._affinity_held(event, deadline)
        fields = dict(pid=pid, call_id=event["seq"], limit_seq=high["seq"], address=address, **before)
        self._event("WORKER_SYSINFO_ENTER", **fields, epoch=self.epoch)
        stop = self._exclusive_exit(pid, call, deadline)
        self._affinity_held(stop, deadline)
        _need(stop["op"] == "EXIT" and stop["is_error"] is False and type(stop["result"]) is int
              and stop["result"] == 0, "failed startup sysinfo")
        _same(before, _frame(self.owned, high, address, deadline), "sysinfo frame changed")
        # Linux arm64 struct sysinfo. Retain only totalram and mem_unit.
        total = int.from_bytes(node._NodeSession._peek(self, pid, address+32, 8), "little")
        unit = int.from_bytes(node._NodeSession._peek(self, pid, address+104, 4), "little")
        _need(unit == 1 and total == before["expected_bytes"],
              "sysinfo memory mismatch")
        self._budget(deadline)
        self._event("WORKER_SYSINFO_EXIT", **fields, epoch=self.epoch, exit_seq=stop["seq"],
                    result=stop["result"], totalram=total, mem_unit=unit, total_bytes=total*unit)

    def _event(self, kind, **fields):
        if kind in {"READ_ENTER", "CHALLENGE", "SELF_CGROUP_ENTER"}:
            seen = any(r["kind"] == "WORKER_SYSINFO_EXIT" for r in self.observer._events)
            _need(seen == (kind != "SELF_CGROUP_ENTER"), "sysinfo startup order")
        return super()._event(kind, **fields)

    def snapshot(self):
        raw = super().snapshot()
        rows = raw["events"]
        entered = sum(r["kind"] == "WORKER_SYSINFO_ENTER" for r in rows)
        exited = sum(r["kind"] == "WORKER_SYSINFO_EXIT" for r in rows)
        _need(entered == exited == 1, "missing or repeated sysinfo")
        raw["schema"] = SCHEMA
        raw["accounting"].update(worker_sysinfo_entered=entered, worker_sysinfo_exited=exited)
        return raw

    def _refusal_raw(self, original, error):
        raw = super()._refusal_raw(original, error)
        rows = self.observer._events
        start = next((r for r in rows if r["kind"] == "WORKER_SYSINFO_ENTER"), None)
        if start is None:
            return raw
        doc = json.loads(raw)
        keep = {r["seq"] for r in doc["events"]}
        keep.update(range(start["limit_seq"], start["seq"]+5))
        doc.update(schema="aragorn/static-task-capture-refusal/worker-sysinfo-v1",
                   selection=doc["selection"] + "-and-sysinfo",
                   events=[r for r in rows if r["seq"] in keep])
        excerpt = canonical_json(doc)
        return excerpt if len(excerpt) <= 128 << 10 else raw
