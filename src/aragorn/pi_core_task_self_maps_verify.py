"""Replay the managed worker's one narrowly versioned startup input.

No acquisition imports or kernel access. A pinned recording can demonstrate
consistent descriptor custody, not authenticate a caller's replacement trace.
"""
from collections import deque
from hashlib import sha256
import re

from .pi_core_source_observation_verify import _fields, _require, _same, _uint


_TEMPLATE = "eaae0aac47b9f73f15b4822dbab809a500a3dd8972cd086161c5b46536b29552"
_FIELDS = {"kind", "seq", "boottime_ns", "pid", "call_id", "epoch", "fd", "count", "offset",
           "held", "confirmed", "worker_maps", "open_seq"}


def _witness(row, worker):
    held = _fields(row["held"], {"mode", "dev", "ino", "rdev", "mnt_id", "uid", "gid",
                                  "nlink", "size", "fs_type", "readonly"})
    dev = held["dev"]
    _require(type(dev) is str and re.fullmatch(r"(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9})", dev)
             and all(int(x) < (1 << 32) for x in dev.split(":")), "STATIC_SELF_MAPS_DEVICE")
    expected = dict(dev=dev, ino=_uint(held["ino"], 1, (1 << 64)-1), rdev="0:0",
                    mnt_id=_uint(held["mnt_id"], 1, (1 << 64)-1), mode=0o100444,
                    uid=worker["uid"], gid=worker["gid"], nlink=1, size=0, fs_type=0x9fa0, readonly=False)
    _same(held, expected, "STATIC_SELF_MAPS_OBJECT")
    _same(row["confirmed"], expected, "STATIC_SELF_MAPS_DUPLICATE")
    _same(row["worker_maps"], dict(pid=worker["pid"], proc_mnt_id=held["mnt_id"], identity=expected),
          "STATIC_SELF_MAPS_WITNESS")


class SelfMapsReplay:
    """In addition to the full trace reader's syscall, generation and all-stop joins."""
    def __init__(self, worker):
        self.worker = worker
        self.history = deque(maxlen=3)
        self.streams = self.calls = self.total = 0
        self.last = None

    def observe_exit(self, entry, stop):
        if entry["pid"] == self.worker["pid"]:
            self.history.append((entry, stop))

    def enter(self, row, entry, query_end):
        _fields(row, _FIELDS)
        fd = _uint(row["fd"], 3, (1 << 31)-1)
        _require(entry["args"][0] == fd and entry["args"][2] == _uint(row["count"]) == 1024
                 and _uint(row["call_id"], 1) == entry["seq"], "STATIC_SELF_MAPS_ARGUMENTS")
        _witness(row, self.worker)
        origin, pos = _uint(row["open_seq"], 1), _uint(row["offset"])
        _require(self.calls < 128 and self.total + 1024 <= 128 << 10, "STATIC_SELF_MAPS_BUDGET")
        if self.last is not None:
            _same(row["held"], self.last["held"], "STATIC_SELF_MAPS_REPLACED")
        if self.last is not None and origin == self.last["open_seq"]:
            prior, stop = self.history[-1]
            _require(prior["seq"] == self.last["call_id"] and prior["syscall"] == 63
                     and stop["seq"] == self.last["exit_seq"] and self.last["result"] > 0
                     and pos == self.last["offset"] and fd == self.last["fd"],
                     "STATIC_SELF_MAPS_CONTINUITY")
        else:
            _require(self.streams < 4 and pos == 0 and len(self.history) == 3, "STATIC_SELF_MAPS_STREAM")
            (opened, _), (limit, _), (metadata, _) = self.history
            _require([start["syscall"] for start, end in self.history] == [56, 261, 79]
                     and [end["result"] for start, end in self.history] == [fd, 0, 0]
                     and opened["seq"] == origin and query_end is not None and query_end < opened["boottime_ns"]
                     and opened["args"][0] == (1 << 64)-100 and opened["args"][2] == 524288
                     and limit["args"][:3] == [0, 3, 0]
                     and metadata["args"][0] == fd and metadata["args"][3] == 4096,
                     "STATIC_SELF_MAPS_OPEN")
            self.streams += 1

    def finish(self, row, operation, stop):
        _fields(row, _FIELDS | {"exit_seq", "result"})
        _require(_uint(row["exit_seq"], 1) == stop["seq"] == operation["seq"] + 2
                 and row["seq"] == stop["seq"] + 2 and row["epoch"] == operation["epoch"] + 1
                 and _uint(row["result"], 0, 1024) == stop["result"] and stop["is_error"] is False
                 and _uint(row["offset"]) == operation["offset"] + row["result"],
                 "STATIC_SELF_MAPS_RESULT")
        _witness(row, self.worker)
        for name in ("fd", "count", "open_seq", "held", "call_id"):
            _same(row[name], operation[name], "STATIC_SELF_MAPS_REPLACED")
        self.last = row
        self.calls += 1
        self.total += row["result"]


_HANDLERS = '''        elif kind == "SELF_MAPS_ENTER" and capget:
            _fields(event, maps_fields)
            tid, call = entered(event, 63)
            _require(tid == leader and executed and file_operation is None and not seen_nonces
                     and not counters["reads_entered"] and tasks[tid]["stop"] is call["entry"]
                     and events[index - 2]["kind"] == "ALL_STOP", "STATIC_SELF_MAPS_ORDER")
            maps_reader.enter(event, call["entry"], last_query_end)
            call["operation"], file_operation = event, tid
            counters["self_maps_entered"] += 1
        elif kind == "SELF_MAPS_EXIT" and capget:
            _fields(event, maps_fields | {"exit_seq", "result"})
            held_epoch(event["epoch"])
            tid = _uint(event["pid"], 1, (1 << 31) - 1)
            call = tasks[leader]["call"]
            _require(tid == leader == file_operation and call is not None and call.get("exit") is not None
                     and call["exit"] is tasks[tid]["stop"] and call["operation"]["kind"] == "SELF_MAPS_ENTER"
                     and events[index - 2]["kind"] == "ALL_STOP" and events[index - 4]["kind"] == "RESUME",
                     "STATIC_SELF_MAPS_EXIT_JOIN")
            maps_reader.finish(event, call["operation"], call["exit"])
            completed_calls.add(event["call_id"])
            tasks[tid]["call"], file_operation = None, None
            counters["self_maps_exited"] += 1
            counters["self_maps_bytes"] += event["result"]
'''


def project_replay(raw):
    """Apply only to the signed predecessor; a trace cannot select this reader."""
    _require(type(raw) is bytes and sha256(raw).hexdigest() == _TEMPLATE, "STATIC_SELF_MAPS_TEMPLATE")

    def replace(before, after):
        nonlocal raw
        needle = before.encode("ascii")
        _require(raw.count(needle) == 1, "STATIC_SELF_MAPS_PROJECTION")
        raw = raw.replace(needle, after.encode("ascii"))

    for name in ("observation", "replay"):
        prefix = "aragorn/static-task-node-source-" + name
        replace(prefix + "/v3", prefix + "/v4")
    init = "    query_count, last_query_end = 0, None"
    replace(init, init + '''
    if capget:
        from .pi_core_task_self_maps_verify import SelfMapsReplay, _FIELDS as maps_fields
        maps_reader = SelfMapsReplay(expected_worker)
        counters.update(self_maps_entered=0, self_maps_exited=0, self_maps_bytes=0)''')
    exit_line = '                    operation = call.get("operation")'
    replace(exit_line, exit_line + '''
                    if capget:
                        maps_reader.observe_exit(call["entry"], event)''')
    replace('{"READ_ENTER", "LOADER_READ_ENTER", "MAP_ENTER", "IO_ENTER"}',
            '{"READ_ENTER", "LOADER_READ_ENTER", "MAP_ENTER", "IO_ENTER", "SELF_MAPS_ENTER"}')
    dispatch = '        elif kind == "CAPGET_ENTER" and capget:'
    replace(dispatch, _HANDLERS + dispatch)
    challenge = '                _require(last_query_end is not None and last_query_end < issued and'
    replace(challenge, '''                _require(index == len(events) and maps_reader.last is not None
                         and maps_reader.last["boottime_ns"] < issued
                         and maps_reader.calls == counters["self_maps_entered"] == counters["self_maps_exited"]
                         and all(r["boottime_ns"] < issued for r in events if r["kind"] == "READ_EXIT"),
                         "STATIC_SELF_MAPS_SEPARATE_CHALLENGE")
''' + challenge)
    replace("verified_self_capget_calls=query_count,recorded_fresh_source_challenge=True",
            "verified_self_capget_calls=query_count,recorded_fresh_source_challenge=True,"
            "verified_self_maps_calls=maps_reader.calls,verified_self_maps_bytes=maps_reader.total")
    return raw
