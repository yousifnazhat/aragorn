"""Independent replay of the fixed worker's bounded startup cgroup reads.

These reads do not count as entrypoint delivery or as challenge progress.
"""
from hashlib import sha256
import re

from .pi_core_source_observation_verify import _require, _same, _uint
from .pi_core_task_self_maps_verify import _witness as _proc_witness


_TEMPLATE = "286c1f55492bc8e6a183909c9d4bde58620e46440031256268a88440c4dcb8a2"
_UNIT = "aragorn-pi-task-worker.service"
_FIELDS = {"kind", "seq", "boottime_ns", "pid", "call_id", "epoch", "fd", "count", "offset", "address",
           "held", "confirmed", "worker_cgroup", "open_seq", "buffer_map"}
_STACK = re.compile(r"([0-9a-f]{1,16})-([0-9a-f]{1,16}) rw-p 0{8,16} 00:00 0 +\[stack\]")


class SelfCgroupReplay:
    def __init__(self, worker):
        _require(worker["unit"] == _UNIT and worker["cgroup"] == "/system.slice/" + worker["unit"],
                 "STATIC_SELF_CGROUP_UNIT")
        self.worker = worker
        self.payload = b"0::" + worker["cgroup"].encode("ascii") + b"\n"
        self.calls = self.total = self.last_seq = 0
        self.identity = self.last_end = None

    def enter(self, row, entry, maps, affinity, events):
        affinity.require_complete()
        fd = _uint(row["fd"], 3, (1 << 31)-1)
        args = entry["args"]
        _require(args[0] == fd and args[1] == _uint(row["address"]) and args[2] == _uint(row["count"]) == 1023
                 and _uint(row["call_id"], 1) == entry["seq"] and _uint(row["offset"]) == 0,
                 "STATIC_SELF_CGROUP_ARGUMENTS")
        mapping = row["buffer_map"]
        match = type(mapping) is str and len(mapping) <= 256 and _STACK.fullmatch(mapping)
        _require(match, "STATIC_SELF_CGROUP_MAPPING")
        low, high = (int(part, 16) for part in match.groups())
        _require(0 < low <= args[1] < args[1] + 1023 <= high < 1 << 63
                 and not args[1] % 8 and not low % 4096 and not high % 4096, "STATIC_SELF_CGROUP_BUFFER")
        _require(self.calls < 4 and maps.last is not None and maps.history, "STATIC_SELF_CGROUP_ORDER")
        # Only completed leader syscalls enter this history. Numeric FD reuse
        # needs a new, successful open after the preceding witnessed read.
        opened, stop = maps.history[-1]
        recent = [r for r in events[:entry["seq"] - 1] if r["kind"] == "STOP" and r["pid"] == entry["pid"]]
        _require(max(affinity.last_seq, self.last_seq) < _uint(row["open_seq"], 1) == opened["seq"]
                 and len(recent) >= 2 and recent[-2] is opened and recent[-1] is stop
                 and opened["syscall"] == 56 and opened["args"][0] == (1 << 64)-100
                 and opened["args"][2] == 524288 and stop["result"] == fd and stop["seq"] < entry["seq"],
                 "STATIC_SELF_CGROUP_OPEN")
        proc = maps.last["held"]
        _same(row["worker_cgroup"], dict(pid=self.worker["pid"], proc_mnt_id=proc["mnt_id"], identity=row["held"]),
              "STATIC_SELF_CGROUP_WITNESS")
        # Reuse the frozen procfs regular-file, duplicate and ownership checks.
        _proc_witness(dict(held=row["held"], confirmed=row["confirmed"], worker_maps=row["worker_cgroup"]), self.worker)
        held = row["held"]
        _require(held["dev"] == proc["dev"] and held["mnt_id"] == proc["mnt_id"] and held["ino"] != proc["ino"],
                 "STATIC_SELF_CGROUP_OBJECT")
        if self.identity is not None:
            _same(held, self.identity, "STATIC_SELF_CGROUP_REPLACED")
        self.identity = held

    def finish(self, row, operation, stop):
        _require(_uint(row["exit_seq"], 1) == stop["seq"] == operation["seq"] + 2
                 and row["seq"] == stop["seq"] + 2 and row["epoch"] == operation["epoch"] + 1
                 and stop["is_error"] is False and _uint(row["result"]) == stop["result"] == len(self.payload)
                 and _uint(row["offset"]) == row["result"], "STATIC_SELF_CGROUP_RESULT")
        for key in ("pid", "fd", "address", "count", "call_id", "open_seq", "held", "confirmed", "worker_cgroup", "buffer_map"):
            _same(row[key], operation[key], "STATIC_SELF_CGROUP_REPLACED")
        _require(row["delivered_hex"] == self.payload.hex(), "STATIC_SELF_CGROUP_PAYLOAD")
        self.calls += 1
        self.total += row["result"]
        self.last_seq, self.last_end = row["seq"], row["boottime_ns"]


_HANDLERS = '''        elif kind == "SELF_CGROUP_ENTER" and capget:
            _fields(event, cgroup_fields)
            tid, call = entered(event, 63)
            _require(tid == leader and executed and file_operation is None and not seen_nonces
                     and not counters["reads_entered"] and tasks[tid]["stop"] is call["entry"]
                     and events[index - 2]["kind"] == "ALL_STOP", "STATIC_SELF_CGROUP_ORDER")
            cgroup_reader.enter(event, call["entry"], maps_reader, affinity, events)
            call["operation"], file_operation = event, tid
            counters["self_cgroup_entered"] += 1
        elif kind == "SELF_CGROUP_EXIT" and capget:
            _fields(event, cgroup_fields | {"exit_seq", "result", "delivered_hex"})
            held_epoch(event["epoch"])
            tid = _uint(event["pid"], 1, (1 << 31) - 1)
            call = tasks[leader]["call"]
            _require(tid == leader == file_operation and call is not None and call.get("exit") is not None
                     and call["exit"] is tasks[tid]["stop"] and call["operation"]["kind"] == "SELF_CGROUP_ENTER"
                     and events[index - 2]["kind"] == "ALL_STOP" and events[index - 4]["kind"] == "RESUME",
                     "STATIC_SELF_CGROUP_EXIT_JOIN")
            cgroup_reader.finish(event, call["operation"], call["exit"])
            completed_calls.add(event["call_id"])
            tasks[tid]["call"], file_operation = None, None
            counters["self_cgroup_exited"] += 1
            counters["self_cgroup_bytes"] += event["result"]
'''


def project_replay(raw):
    """Extend only the independently pinned v5 reader; never change the syscall set."""
    _require(type(raw) is bytes and sha256(raw).hexdigest() == _TEMPLATE, "STATIC_SELF_CGROUP_TEMPLATE")

    def replace(before, after):
        nonlocal raw
        needle = before.encode("ascii")
        _require(raw.count(needle) == 1, "STATIC_SELF_CGROUP_PROJECTION")
        raw = raw.replace(needle, after.encode("ascii"))

    for name in ("observation", "replay"):
        prefix = "aragorn/static-task-node-source-" + name
        replace(prefix + "/v5", prefix + "/v6")
    init = "        affinity = SelfAffinityReplay()"
    replace(init, init + '''
        from .pi_core_task_self_cgroup_verify import SelfCgroupReplay, _FIELDS as cgroup_fields
        cgroup_reader = SelfCgroupReplay(expected_worker)
        counters.update(self_cgroup_entered=0, self_cgroup_exited=0, self_cgroup_bytes=0)''')
    replace('"IO_ENTER", "SELF_MAPS_ENTER"}', '"IO_ENTER", "SELF_MAPS_ENTER", "SELF_CGROUP_ENTER"}')
    dispatch = '        elif kind == "SELF_AFFINITY_ENTER" and capget:'
    replace(dispatch, _HANDLERS + dispatch)
    reads = '            if capget and kind == "READ_ENTER":'
    replace(reads, reads + '''
                _require(cgroup_reader.calls > 0, "STATIC_SELF_CGROUP_INCOMPLETE")''')
    challenge = '                _require(affinity.last_end < issued'
    replace(challenge, '''                _require(cgroup_reader.last_end is not None and cgroup_reader.last_end < issued
                         and cgroup_reader.calls == counters["self_cgroup_entered"] == counters["self_cgroup_exited"],
                         "STATIC_SELF_CGROUP_SEPARATE_CHALLENGE")
''' + challenge)
    outputs = "verified_self_affinity_successes=affinity.successes"
    replace(outputs, outputs + ",verified_self_cgroup_calls=cgroup_reader.calls,"
            "verified_self_cgroup_bytes=cgroup_reader.total")
    return raw
