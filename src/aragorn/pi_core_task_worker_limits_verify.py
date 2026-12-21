"""Reconstruct the original worker's two cgroup2 startup reads, not source or health."""
from hashlib import sha256
import re

from .pi_core_source_observation_verify import _fields, _require, _same, _uint
from .pi_core_task_self_cgroup_verify import _STACK, _UNIT


_TEMPLATE = "6453a1b7e36e3d55f6f7d54edc15892c14eb44d1a14b2e854f4b85e45e8cca62"
_NAMES = ("memory.max", "memory.high")
_SAMPLE = {"pid", "call_id", "fd", "count", "address", "held", "confirmed", "worker_limit",
           "open_seq", "buffer_map", "membership_seq", "name", "limit_hex"}
_FIELDS = _SAMPLE | {"kind", "seq", "boottime_ns", "epoch", "offset"}
_U64 = (1 << 64) - 1


def _value(value):
    _require(type(value) is str and re.fullmatch(r"[0-9a-f]{4,42}", value) and not len(value) % 2,
             "STATIC_WORKER_LIMIT_HEX")
    data = bytes.fromhex(value)
    _require(data == b"max\n" or re.fullmatch(rb"(?:0|[1-9][0-9]{0,19})\n", data) and int(data[:-1]) <= _U64,
             "STATIC_WORKER_LIMIT_VALUE")
    return data


def _object(row, worker, proc):
    held = _fields(row["held"], {"mode", "dev", "ino", "rdev", "mnt_id", "uid", "gid", "nlink",
                                  "size", "fs_type", "readonly"})
    dev = held["dev"]
    _require(type(dev) is str and re.fullmatch(r"(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9})", dev)
             and all(int(n) < 1 << 32 for n in dev.split(":")) and dev != proc["dev"]
             and held["mnt_id"] != proc["mnt_id"], "STATIC_WORKER_LIMIT_MOUNT")
    expected = dict(mode=0o100644, dev=dev, ino=_uint(held["ino"], 1, _U64), rdev="0:0",
                    mnt_id=_uint(held["mnt_id"], 1, _U64), uid=0, gid=0, nlink=1, size=0,
                    fs_type=0x63677270, readonly=True)
    _same(held, expected, "STATIC_WORKER_LIMIT_OBJECT")
    _same(row["confirmed"], expected, "STATIC_WORKER_LIMIT_DUPLICATE")
    _same(row["worker_limit"], dict(unit=worker["unit"], name=row["name"], identity=expected),
          "STATIC_WORKER_LIMIT_WITNESS")
    return expected


class WorkerLimitReplay:
    """Replay paired reads against previously verified SELF_CGROUP_EXIT records."""
    def __init__(self, worker):
        _require(worker["unit"] == _UNIT and worker["cgroup"] == "/system.slice/" + _UNIT,
                 "STATIC_WORKER_LIMIT_UNIT")
        self.worker = worker
        self.files = {}
        self.last = None
        self.calls = self.total = 0

    def enter(self, row, entry, membership, events):
        _fields(row, _FIELDS)
        _require(self.calls < 8 and row["name"] == _NAMES[self.calls % 2], "STATIC_WORKER_LIMIT_ORDER")
        _require(membership["kind"] == "SELF_CGROUP_EXIT" and membership["pid"] == self.worker["pid"]
                 and _uint(row["membership_seq"], 1) == membership["seq"] < entry["seq"]
                 and (self.last is None or (membership["seq"] == self.last["membership_seq"]
                      if self.calls % 2 else membership["seq"] > self.last["seq"])), "STATIC_WORKER_LIMIT_MEMBERSHIP")
        fd, address = _uint(row["fd"], 3, (1 << 31)-1), _uint(row["address"], 1)
        _require(row["kind"] == "WORKER_LIMIT_ENTER" and row["pid"] == self.worker["pid"] == entry["pid"]
                 and entry["start_ticks"] == self.worker["start_ticks"] and entry["op"] == "ENTRY"
                 and entry["syscall"] == 63 and _uint(row["call_id"], 1) == entry["seq"]
                 and _uint(row["offset"]) == 0 and _uint(row["count"]) == 31
                 and entry["args"][:3] == [fd, address, 31], "STATIC_WORKER_LIMIT_ARGUMENTS")
        mapping = row["buffer_map"]
        match = type(mapping) is str and len(mapping) <= 256 and _STACK.fullmatch(mapping)
        _require(match and mapping == membership["buffer_map"], "STATIC_WORKER_LIMIT_MAPPING")
        low, high = (int(part, 16) for part in match.groups())
        _require(address == membership["address"] - 32 and not address % 8 and not (low | high) % 4096
                 and 0 < low <= address < address + 1023 <= high < 1 << 63, "STATIC_WORKER_LIMIT_BUFFER")
        prior = self.last if self.calls % 2 else membership
        self._origin(events, prior, entry, row, membership["address"] + 1024)
        held = _object(row, self.worker, membership["held"])
        _value(row["limit_hex"])
        if row["name"] in self.files:
            _same(self.files[row["name"]], [held, row["limit_hex"]], "STATIC_WORKER_LIMIT_REPLACED")
        elif self.files:
            other = self.files["memory.max"][0]
            _require(held["ino"] != other["ino"] and held["dev"] == other["dev"]
                     and held["mnt_id"] == other["mnt_id"], "STATIC_WORKER_LIMIT_DISTINCT_FILES")

    def _origin(self, events, prior, entry, row, path_address):
        # Use actual leader stops in both full records and bounded excerpts.
        recent = []
        for event in events:
            if event["seq"] >= entry["seq"]:
                break
            if event["kind"] == "STOP" and event["pid"] == self.worker["pid"] and event["seq"] > prior["seq"]:
                recent.append(event)
        recent = recent[-4:]
        _require(len(recent) == 4 and all(r["start_ticks"] == self.worker["start_ticks"] for r in recent),
                 "STATIC_WORKER_LIMIT_ORIGIN")
        close, closed, opened, got = recent
        _require(close["seq"] < closed["seq"] < opened["seq"] < got["seq"]
                 and close["op"] == "ENTRY" and close["syscall"] == 57 and close["args"][0] == prior["fd"]
                 and closed["op"] == "EXIT" and _uint(closed["result"]) == 0 and closed["is_error"] is False
                 and opened["op"] == "ENTRY" and opened["syscall"] == 56 and opened["seq"] == _uint(row["open_seq"], 1)
                 and opened["args"][:3] == [(1 << 64)-100, path_address, 524288]
                 and got["op"] == "EXIT" and got["is_error"] is False and got["result"] == row["fd"],
                 "STATIC_WORKER_LIMIT_OPEN")

    def finish(self, row, operation, stop):
        _fields(row, _FIELDS | {"exit_seq", "result", "delivered_hex"})
        _require(row["kind"] == "WORKER_LIMIT_EXIT" and stop["op"] == "EXIT"
                 and stop["pid"] == self.worker["pid"] and stop["start_ticks"] == self.worker["start_ticks"]
                 and _uint(row["exit_seq"], 1) == stop["seq"] == operation["seq"] + 2
                 and row["seq"] == stop["seq"] + 2 and row["epoch"] == operation["epoch"] + 1
                 and stop["is_error"] is False
                 and _uint(row["result"]) == stop["result"] == len(_value(operation["limit_hex"]))
                 and _uint(row["offset"]) == row["result"], "STATIC_WORKER_LIMIT_RESULT")
        for key in _SAMPLE:
            _same(row[key], operation[key], "STATIC_WORKER_LIMIT_REPLACED")
        _require(row["delivered_hex"] == row["limit_hex"], "STATIC_WORKER_LIMIT_PAYLOAD")
        self.files[row["name"]] = [row["held"], row["limit_hex"]]
        self.calls += 1
        self.total += row["result"]
        self.last = row

    def require_complete(self, memberships):
        _require(self.calls == 2 * memberships, "STATIC_WORKER_LIMIT_INCOMPLETE")


_HANDLERS = '''        elif kind == "WORKER_LIMIT_ENTER" and capget:
            _fields(event, limit_fields)
            tid, call = entered(event, 63)
            _require(tid == leader and executed and file_operation is None and not seen_nonces
                     and cgroup_reader.calls and not counters["reads_entered"] and tasks[tid]["stop"] is call["entry"]
                     and events[index - 2]["kind"] == "ALL_STOP", "STATIC_WORKER_LIMIT_ORDER")
            limits.enter(event, call["entry"], events[cgroup_reader.last_seq - 1], events)
            call["operation"], file_operation = event, tid
            counters["worker_limit_entered"] += 1
        elif kind == "WORKER_LIMIT_EXIT" and capget:
            _fields(event, limit_fields | {"exit_seq", "result", "delivered_hex"})
            held_epoch(event["epoch"])
            tid = _uint(event["pid"], 1, (1 << 31) - 1)
            call = tasks[leader]["call"]
            _require(tid == leader == file_operation and call is not None and call.get("exit") is not None
                     and call["exit"] is tasks[tid]["stop"] and call["operation"]["kind"] == "WORKER_LIMIT_ENTER"
                     and events[index - 2]["kind"] == "ALL_STOP" and events[index - 4]["kind"] == "RESUME",
                     "STATIC_WORKER_LIMIT_EXIT_JOIN")
            limits.finish(event, call["operation"], call["exit"])
            completed_calls.add(event["call_id"])
            tasks[tid]["call"], file_operation = None, None
            counters["worker_limit_exited"] += 1
            counters["worker_limit_bytes"] += event["result"]
'''


def project_replay(raw):
    """Extend only the pinned v6 verifier; controller reads never join the ordinary syscall set."""
    _require(type(raw) is bytes and sha256(raw).hexdigest() == _TEMPLATE, "STATIC_WORKER_LIMIT_TEMPLATE")

    def replace(before, after):
        nonlocal raw
        needle = before.encode("ascii")
        _require(raw.count(needle) == 1, "STATIC_WORKER_LIMIT_PROJECTION")
        raw = raw.replace(needle, after.encode("ascii"))

    for name in ("observation", "replay"):
        prefix = "aragorn/static-task-node-source-" + name
        replace(prefix + "/v6", prefix + "/v7")
    init = "        cgroup_reader = SelfCgroupReplay(expected_worker)"
    replace(init, init + '''
        from .pi_core_task_worker_limits_verify import WorkerLimitReplay, _FIELDS as limit_fields
        limits = WorkerLimitReplay(expected_worker)
        counters.update(worker_limit_entered=0, worker_limit_exited=0, worker_limit_bytes=0)''')
    replace('"SELF_MAPS_ENTER", "SELF_CGROUP_ENTER"}', '"SELF_MAPS_ENTER", "SELF_CGROUP_ENTER", "WORKER_LIMIT_ENTER"}')
    dispatch = '        elif kind == "SELF_CGROUP_ENTER" and capget:'
    replace(dispatch, _HANDLERS + dispatch + '''
            limits.require_complete(cgroup_reader.calls)''')
    reads = '            if capget and kind == "READ_ENTER":'
    replace(reads, reads + '''
                limits.require_complete(cgroup_reader.calls)''')
    challenge = '                _require(cgroup_reader.last_end is not None and cgroup_reader.last_end < issued'
    replace(challenge, '''                limits.require_complete(cgroup_reader.calls)
                _require(limits.last is not None and limits.last["boottime_ns"] < issued
                         and limits.calls == counters["worker_limit_entered"] == counters["worker_limit_exited"],
                         "STATIC_WORKER_LIMIT_SEPARATE_CHALLENGE")
''' + challenge)
    outputs = "verified_self_cgroup_bytes=cgroup_reader.total"
    replace(outputs, outputs + ",verified_worker_limit_calls=limits.calls,verified_worker_limit_bytes=limits.total")
    return raw
