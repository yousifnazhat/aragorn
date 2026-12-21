"""Only the original stopped leader's managed ARM64 startup CPU query."""
import json
import re
import threading

from . import pi_core_node_source_observer as node, pi_core_task_capget_profile as profile
from . import pi_core_task_owner_roles as roles
from .oci_worker_protocol import canonical_json
from .pi_core_state_admission import _need, _same


SCHEMA = "aragorn/static-task-node-source-observation/v5"
_PRIVATE = re.compile(rb"([0-9a-f]{1,16})-([0-9a-f]{1,16}) rw-p 0{8,16} 00:00 0 *(?:\[heap\]|\[stack\])?")


def _frame(owned, address, size, deadline):
    def read(name, limit):
        return roles.kernel._read(owned._proc, name, limit, owned._mount, deadline)

    rows = [r for r in read("status", 65536).splitlines() if r.startswith(b"Cpus_allowed:")]
    _need(len(rows) == 1 and re.fullmatch(rb"Cpus_allowed:[ \t]+[0-9a-f]{1,8}(?:,[0-9a-f]{8}){0,255}",
                                         rows[0]), "invalid leader CPU allowance")
    allowed = int(rows[0].split()[1].replace(b",", b""), 16)
    _need(allowed > 0, "empty leader CPU allowance")
    # Retain only the private buffer mapping, never maps contents or a file-backed name.
    matches = []
    for row in read("maps", 1 << 20).splitlines():
        m = _PRIVATE.fullmatch(row) if len(row) <= 256 else None
        if m:
            lo, hi = (int(x, 16) for x in m.groups())
            if 0 < lo <= address and address + size <= hi < 2**63 and lo % 4096 == hi % 4096 == 0:
                matches.append(row.decode("ascii"))
    _need(len(matches) == 1, "affinity destination is not a single private buffer")
    return dict(buffer_map=matches[0], allowed_hex=format(allowed, "x"))


def _request(rows, event, pid):
    target, size, address = event["args"][:3]
    _need(all(type(v) is int for v in (target, size, address)) and 0 < address < 2**63
          and not address % 8 and not any(r["kind"] in {"READ_ENTER", "CHALLENGE"} for r in rows),
          "affinity outside startup or invalid arguments")
    maps = [r for r in rows if r["kind"] == "SELF_MAPS_EXIT"]
    done = [r for r in rows if r["kind"] == "SELF_AFFINITY_EXIT"]
    _need(maps and maps[-1]["pid"] == pid and len(done) < 8, "missing maps or affinity query limit")
    if done and done[-1]["result"] == -22:
        # Observe a bounded libc sizing sequence. The observer issues no calls or retries.
        _need(target == done[-1]["target"] and size == 2*done[-1]["size"] <= 1024,
              "affinity sizing changed")
    elif done and target == 0:
        _need(size == 128, "unexpected implicit self buffer")
    else:
        stops = [r for r in rows if r["kind"] == "STOP" and r["pid"] == pid]
        _need((target, size) == (pid, 32) and len(stops) >= 2
              and (not done or maps[-1]["open_seq"] > done[-1]["seq"]), "not a fresh self query")
        close, ok = stops[-2:]
        _need(close["seq"] > maps[-1]["seq"] and close["op"] == "ENTRY" and close["syscall"] == 57
              and close["args"][0] == maps[-1]["fd"] and ok["op"] == "EXIT" and ok["result"] == 0
              and ok["is_error"] is False, "self query did not follow maps close")
    return done, dict(pid=pid, call_id=event["seq"], target=target, size=size, address=address)


class SelfAffinity:
    """Projected ahead of the retained self-maps reader; never changes the ordinary list."""

    def _affinity_held(self, stop, deadline):
        self._budget(deadline)
        o, w = self.observer, self.owned
        task = self.tasks[w.pid]
        _need(threading.current_thread() is self.thread and o._thread == self.thread.native_id
              and not self.stopping and not self._in_challenge and o._attached and o._executed
              and not o._close_attempted and o._node_session is self and o._owned is w and o._pidfd == w.pidfd
              and self._held._lifetime is self._life and self._life._session is self
              and task["joined"] and task["stopped"] and task["stop_seq"] == stop["seq"]
              and stop["pid"] == w.pid == w.worker["pid"]
              and stop["start_ticks"] == task["start_ticks"] == w.worker["start_ticks"]
              and o._events[stop["seq"] - 1] is stop and stop["kind"] == "STOP"
              and stop["event"] == 0 and stop["status"] == 0x857f, "affinity lost original leader")
        self._held._custody()
        self._life.require_active(o)
        self._budget(deadline)

    def _affinity(self, event, deadline):
        _need(getattr(profile, "SELF_AFFINITY_SCHEMA", None) == SCHEMA
              and self._held.capget_profile_digest == profile.PROFILE_DIGEST,
              "no pinned affinity profile")
        self._affinity_held(event, deadline)
        pid = self.owned.pid
        task = self.tasks[pid]
        _need(task["call"] is None and event["syscall"] == 123 and event["op"] == "ENTRY",
              "wrong affinity stop")
        done, fields = _request(self.observer._events[:event["seq"]-1], event, pid)
        address, size = fields["address"], fields["size"]
        task["entry_seen"] = True
        call = task["call"] = dict(nr=123, args=event["args"], seq=event["seq"])
        self._barrier(deadline)
        before = _frame(self.owned, address, size, deadline)
        _need(not done or before["allowed_hex"] == done[-1]["allowed_hex"], "startup affinity changed")
        self._event("SELF_AFFINITY_ENTER", **fields, epoch=self.epoch, **before)
        stop = self._exclusive_exit(pid, call, deadline)
        self._affinity_held(stop, deadline)
        _same(before, _frame(self.owned, address, size, deadline), "affinity frame changed")
        result = stop["result"]
        _need(type(result) is int and stop["op"] == "EXIT", "unknown affinity result")
        if stop["is_error"] is True and result == -22 and size < 1024:
            mask = b""
        else:
            _need(stop["is_error"] is False and 0 < result <= size and result % 8 == 0,
                  "invalid affinity result")
            # Like capget, this exact ABI field is obtained only under the exclusive
            # exit barrier. Never read libc's not-yet-initialized buffer tail.
            mask = node._NodeSession._peek(self, pid, address, result)
            _need(len(mask) == result and int.from_bytes(mask, "little") == int(before["allowed_hex"], 16),
                  "kernel CPU mask mismatch")
        self._budget(deadline)
        self._event("SELF_AFFINITY_EXIT", **fields, epoch=self.epoch, **before, exit_seq=stop["seq"],
                    result=result, mask_hex=mask.hex())

    def _event(self, kind, **data):
        if kind == "READ_ENTER":
            _need(self._affinity_complete(), "source before complete affinity query")
        return super()._event(kind, **data)

    def _affinity_complete(self):
        last = next((r for r in reversed(self.observer._events)
                     if r["kind"] in {"SELF_AFFINITY_ENTER", "SELF_AFFINITY_EXIT"}), None)
        return last is not None and last["kind"] == "SELF_AFFINITY_EXIT" and last["result"] > 0

    def snapshot(self):
        raw = super().snapshot()
        entered = sum(r["kind"] == "SELF_AFFINITY_ENTER" for r in raw["events"])
        done = [r for r in raw["events"] if r["kind"] == "SELF_AFFINITY_EXIT"]
        _need(0 < entered == len(done) <= 8 and self._affinity_complete(), "incomplete affinity trace")
        raw["schema"] = SCHEMA
        raw["accounting"].update(self_affinity_entered=entered, self_affinity_exited=len(done),
                                 self_affinity_successes=sum(r["result"] > 0 for r in done))
        return raw

    def _refusal_raw(self, original, error):
        raw = super()._refusal_raw(original, error)
        doc = json.loads(raw)
        if doc["schema"] != "aragorn/static-task-capture-refusal/self-maps-v1":
            return raw
        events = self.observer._events
        calls = [r for r in events if r["kind"] == "SELF_AFFINITY_ENTER"]
        if not calls:
            return raw
        keep = {r["seq"] for r in doc["events"]}
        for row in calls:
            # Keep the close and the observed exclusive interval, including partial failures.
            leader = [r["seq"] for r in events[:row["call_id"]-1]
                      if r["kind"] == "STOP" and r["pid"] == row["pid"]]
            keep.update(range(leader[-2], row["seq"]+5))
        doc.update(schema="aragorn/static-task-capture-refusal/self-affinity-v1",
                   selection=doc["selection"] + "-and-affinity",
                   events=[r for r in events if r["seq"] in keep])
        excerpt = canonical_json(doc)
        return excerpt if len(excerpt) <= 128 << 10 else raw
