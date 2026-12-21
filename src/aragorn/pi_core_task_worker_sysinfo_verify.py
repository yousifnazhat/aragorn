"""Independent replay of one managed ARM64 worker startup memory query.

Only the recorded memory totals are checked. A failed open is not pathname
evidence, and the startup query cannot substitute for source or health.
"""
from hashlib import sha256

from .pi_core_source_observation_verify import _fields, _require, _same, _uint
from .pi_core_task_self_cgroup_verify import _STACK, _UNIT


_TEMPLATE = "b2e6ed280fee009cc52f94796a69e61855023938f43236c04cc593407491571b"
_SAMPLE = {"pid", "call_id", "address", "buffer_map", "limit_seq", "expected_bytes"}
_FIELDS = _SAMPLE | {"kind", "seq", "boottime_ns", "epoch"}
_EXIT = _FIELDS | {"exit_seq", "result", "totalram", "mem_unit", "total_bytes"}
_U64 = (1 << 64) - 1


def _preamble(events, entry, high):
    """Check registers and raw return values in both v8 and retained excerpts."""
    prefix, recent = {}, []
    for row in events:
        if row["seq"] >= entry["seq"]:
            break
        prefix[row["seq"]] = row
        if row["kind"] == "STOP" and row["pid"] == entry["pid"] and row["seq"] > high["seq"]:
            recent.append(row)
    member = prefix.get(high["membership_seq"])
    _require(member is not None and member["kind"] == "SELF_CGROUP_EXIT" and member["pid"] == entry["pid"]
             and member["seq"] < high["seq"] and member["address"] == high["address"] + 32,
             "STATIC_WORKER_SYSINFO_MEMBERSHIP")
    opened = prefix.get(member["open_seq"])
    _require(opened is not None and opened["kind"] == "STOP" and opened["op"] == "ENTRY"
             and opened["pid"] == entry["pid"] and opened["start_ticks"] == entry["start_ticks"]
             and opened["seq"] < member["seq"] and opened["syscall"] == 56 and 0 < opened["args"][1] - 768 < 1 << 63,
             "STATIC_WORKER_SYSINFO_OPEN")
    _require(len(recent) == 8 and all(r["start_ticks"] == entry["start_ticks"] for r in recent)
             and all(a["seq"] < b["seq"] for a, b in zip(recent, recent[1:])), "STATIC_WORKER_SYSINFO_HISTORY")
    pointer = high["address"] - 88
    expected = ((57, [high["fd"]], 0), (261, [0, 9, 0, pointer], 0), (261, [0, 2, 0, pointer], 0),
                (56, [(1 << 64)-100, opened["args"][1]-768, 524288], -2))
    for start, end, (number, args, result) in zip(recent[::2], recent[1::2], expected):
        _require(start["event"] == end["event"] == 0
                 and start["op"] == "ENTRY" and start["syscall"] == number and end["op"] == "EXIT"
                 and type(end["result"]) is int and end["result"] == result
                 and end["is_error"] is (result < 0), "STATIC_WORKER_SYSINFO_HISTORY")
        _same(start["args"][:len(args)], args, "STATIC_WORKER_SYSINFO_HISTORY")


class WorkerSysinfoReplay:
    """Join the query to the verified high-limit read on the original generation."""
    def __init__(self, worker):
        _require(worker["unit"] == _UNIT and worker["cgroup"] == "/system.slice/" + _UNIT,
                 "STATIC_WORKER_SYSINFO_UNIT")
        self.worker = worker
        self.calls = 0
        self.last_end = self.pending = None

    def enter(self, row, entry, last_limit, events):
        _fields(row, _FIELDS)
        _require(not self.calls and self.pending is None and last_limit is not None
                 and last_limit["kind"] == "WORKER_LIMIT_EXIT" and last_limit["name"] == "memory.high"
                 and last_limit["pid"] == self.worker["pid"]
                 and _uint(row["limit_seq"], 1) == last_limit["seq"] < entry["seq"], "STATIC_WORKER_SYSINFO_LIMIT")
        _require(row["kind"] == "WORKER_SYSINFO_ENTER" and row["pid"] == self.worker["pid"] == entry["pid"]
                 and entry["start_ticks"] == self.worker["start_ticks"] and entry["op"] == "ENTRY"
                 and entry["syscall"] == 179 and _uint(row["call_id"], 1) == entry["seq"]
                 and entry["args"][0] == row["address"], "STATIC_WORKER_SYSINFO_ARGUMENTS")
        address, mapping = _uint(row["address"], 1), row["buffer_map"]
        match = type(mapping) is str and len(mapping) <= 256 and _STACK.fullmatch(mapping)
        _require(match and mapping == last_limit["buffer_map"], "STATIC_WORKER_SYSINFO_MAPPING")
        low, high = (int(part, 16) for part in match.groups())
        _require(address == last_limit["address"] + 5048 and not address % 16 and not (low | high) % 4096
                 and 0 < low <= address < address + 112 <= high < 1 << 63, "STATIC_WORKER_SYSINFO_BUFFER")
        _require(not _uint(row["expected_bytes"], 1, _U64) % 4096, "STATIC_WORKER_SYSINFO_PAGES")
        _preamble(events, entry, last_limit)
        self.pending = row

    def finish(self, row, operation, stop):
        _fields(row, _EXIT)
        _same(self.pending, operation, "STATIC_WORKER_SYSINFO_OPERATION")
        _require(row["kind"] == "WORKER_SYSINFO_EXIT" and stop["op"] == "EXIT"
                 and stop["pid"] == self.worker["pid"] and stop["start_ticks"] == self.worker["start_ticks"]
                 and _uint(row["exit_seq"], 1) == stop["seq"] == operation["seq"] + 2
                 and row["seq"] == stop["seq"] + 2 and row["epoch"] == operation["epoch"] + 1
                 and stop["is_error"] is False and _uint(row["result"]) == _uint(stop["result"]) == 0,
                 "STATIC_WORKER_SYSINFO_RESULT")
        for key in _SAMPLE:
            _same(row[key], operation[key], "STATIC_WORKER_SYSINFO_REPLACED")
        ram = _uint(row["totalram"], 1, _U64)
        unit = _uint(row["mem_unit"], 1, (1 << 32) - 1)
        _require(unit == 1 and ram * unit == _uint(row["total_bytes"], 1, _U64) == row["expected_bytes"],
                 "STATIC_WORKER_SYSINFO_TOTAL")
        self.calls += 1
        self.last_end, self.pending = row["boottime_ns"], None


_HANDLERS = '''        elif kind == "WORKER_SYSINFO_ENTER" and capget:
            _fields(event, sysinfo_fields)
            tid, call = entered(event, 179)
            _require(tid == leader and executed and file_operation is None and not seen_nonces
                     and not counters["reads_entered"] and tasks[tid]["stop"] is call["entry"]
                     and events[index - 2]["kind"] == "ALL_STOP", "STATIC_WORKER_SYSINFO_ORDER")
            limits.require_complete(cgroup_reader.calls)
            sysinfo.enter(event, call["entry"], limits.last, events)
            call["operation"], file_operation = event, tid
            counters["worker_sysinfo_entered"] += 1
        elif kind == "WORKER_SYSINFO_EXIT" and capget:
            _fields(event, sysinfo_exit)
            held_epoch(event["epoch"])
            tid = _uint(event["pid"], 1, (1 << 31) - 1)
            call = tasks[leader]["call"]
            _require(tid == leader == file_operation and call is not None and call.get("exit") is not None
                     and call["exit"] is tasks[tid]["stop"] and call["operation"]["kind"] == "WORKER_SYSINFO_ENTER"
                     and events[index - 2]["kind"] == "ALL_STOP" and events[index - 4]["kind"] == "RESUME",
                     "STATIC_WORKER_SYSINFO_EXIT_JOIN")
            sysinfo.finish(event, call["operation"], call["exit"])
            completed_calls.add(event["call_id"])
            tasks[tid]["call"], file_operation = None, None
            counters["worker_sysinfo_exited"] += 1
'''


def project_replay(raw):
    """The v7 reader is immutable. Only the nominated managed successor admits 179."""
    _require(type(raw) is bytes and sha256(raw).hexdigest() == _TEMPLATE, "STATIC_WORKER_SYSINFO_TEMPLATE")

    def replace(before, after):
        nonlocal raw
        needle = before.encode("ascii")
        _require(raw.count(needle) == 1, "STATIC_WORKER_SYSINFO_PROJECTION")
        raw = raw.replace(needle, after.encode("ascii"))

    for name in ("observation", "replay"):
        prefix = "aragorn/static-task-node-source-" + name
        replace(prefix + "/v7", prefix + "/v8")
    init = "        limits = WorkerLimitReplay(expected_worker)"
    replace(init, init + '''
        from .pi_core_task_worker_sysinfo_verify import WorkerSysinfoReplay, _FIELDS as sysinfo_fields, _EXIT as sysinfo_exit
        sysinfo = WorkerSysinfoReplay(expected_worker)
        counters.update(worker_sysinfo_entered=0, worker_sysinfo_exited=0)''')
    replace("number in {90, 123, 220, 435}", "number in {90, 123, 179, 220, 435}")
    entry = "                             (number == 123 and capget and executed and tid == leader and not seen_nonces"
    replace(entry, '''                             (number == 179 and capget and executed and tid == leader and not seen_nonces
                              and not counters["reads_entered"] and not counters["worker_sysinfo_entered"]
                              and cgroup_reader.calls and limits.calls == 2 * cgroup_reader.calls) or
''' + entry)
    replace("                    if number == 123:", '''                    if number == 179:
                        _require(operation is not None and operation["kind"] == "WORKER_SYSINFO_ENTER"
                                 and tid == file_operation, "STATIC_WORKER_SYSINFO_UNATTESTED_EXIT")
                        call["exit"] = event
                    elif number == 123:''')
    dispatch = '        elif kind == "SELF_CGROUP_ENTER" and capget:'
    replace(dispatch, _HANDLERS + dispatch + '''
            _require(not counters["worker_sysinfo_entered"], "STATIC_WORKER_SYSINFO_ORDER")''')
    reads = '            if capget and kind == "READ_ENTER":'
    replace(reads, reads + '''
                _require(sysinfo.calls == 1, "STATIC_WORKER_SYSINFO_INCOMPLETE")''')
    challenge = '                _require(limits.last is not None and limits.last["boottime_ns"] < issued'
    replace(challenge, '''                _require(sysinfo.calls == counters["worker_sysinfo_entered"] == counters["worker_sysinfo_exited"] == 1
                         and sysinfo.last_end < issued, "STATIC_WORKER_SYSINFO_SEPARATE_CHALLENGE")
''' + challenge)
    outputs = "verified_worker_limit_bytes=limits.total"
    replace(outputs, outputs + ",verified_worker_sysinfo_calls=sysinfo.calls")
    return raw
