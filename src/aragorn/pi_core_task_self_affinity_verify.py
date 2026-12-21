"""Independent replay of recorded ARM64 startup affinity queries.

This extends the pinned self-maps reader only. No observer imports, live
syscalls, retries, or credit for source bytes or health.
"""
from hashlib import sha256
import re

from .pi_core_source_observation_verify import _fields, _require, _same, _uint


_TEMPLATE = "3a14b85bb5fd73a17a3dd5711a2a3d18481ea29b1878ce53e013b1364b48984d"
_SAMPLE = {"pid", "call_id", "target", "size", "address", "buffer_map", "allowed_hex"}
_FIELDS = {"kind", "seq", "boottime_ns", "epoch"} | _SAMPLE
_BUFFER = re.compile(r"([0-9a-f]{1,16})-([0-9a-f]{1,16}) rw-p 0{8,16} 00:00 0 *(?:\[heap\]|\[stack\])?")


class SelfAffinityReplay:
    """Check the raw register join and independently compare both CPU witnesses."""

    def __init__(self):
        self.calls = self.successes = 0
        self.pending = self.allowed = self.last_end = None
        self.last_seq = 0

    def enter(self, row, entry, maps):
        target = _uint(row["target"], 0, (1 << 31)-1)
        size, address = _uint(row["size"], 1, 1024), _uint(row["address"], 1, (1 << 63)-1)
        _require(entry["args"][:3] == [target, size, address] and _uint(row["call_id"], 1) == entry["seq"],
                 "STATIC_SELF_AFFINITY_ARGUMENTS")
        _require(self.calls < 8 and maps.last is not None and maps.last["seq"] < entry["seq"],
                 "STATIC_SELF_AFFINITY_ORDER")
        if self.pending is not None:
            _require((target, size) == self.pending, "STATIC_SELF_AFFINITY_RESIZE")
        elif target == entry["pid"] and size == 32:
            # history holds only completed leader calls (including close).
            prior, stop = maps.history[-1]
            _require(maps.last["open_seq"] > self.last_seq and maps.last["seq"] < prior["seq"]
                     and prior["syscall"] == 57 and prior["args"][0] == maps.last["fd"]
                     and stop["result"] == 0, "STATIC_SELF_AFFINITY_MAPS_CLOSE")
        else:
            _require(self.successes > 0 and (target, size) == (0, 128), "STATIC_SELF_AFFINITY_TARGET")
        mapping = row["buffer_map"]
        match = type(mapping) is str and len(mapping) <= 256 and _BUFFER.fullmatch(mapping)
        _require(match, "STATIC_SELF_AFFINITY_MAPPING")
        low, high = (int(part, 16) for part in match.groups())
        _require(0 < low <= address < address + size <= high < 1 << 63 and not address % 8
                 and not low % 4096 and not high % 4096, "STATIC_SELF_AFFINITY_BUFFER")
        allowed = row["allowed_hex"]
        _require(type(allowed) is str and re.fullmatch(r"[1-9a-f][0-9a-f]{0,2047}", allowed)
                 and (self.allowed is None or self.allowed == allowed), "STATIC_SELF_AFFINITY_ALLOWED")
        self.allowed = allowed

    def finish(self, row, operation, stop):
        _require(_uint(row["exit_seq"], 1) == stop["seq"] == operation["seq"] + 2
                 and row["seq"] == stop["seq"] + 2 and row["epoch"] == operation["epoch"] + 1
                 and type(row["result"]) is int and stop["result"] == row["result"],
                 "STATIC_SELF_AFFINITY_RESULT")
        for key in _SAMPLE:
            _same(row[key], operation[key], "STATIC_SELF_AFFINITY_REPLACED")
        size, result, mask = row["size"], row["result"], row["mask_hex"]
        if result == -22:
            _require(stop["is_error"] is True and size < 1024 and mask == "", "STATIC_SELF_AFFINITY_EINVAL")
            self.pending = (row["target"], size * 2)
        else:
            _require(stop["is_error"] is False and 0 < result <= size and result % 8 == 0
                     and type(mask) is str and len(mask) == 2 * result and re.fullmatch(r"[0-9a-f]+", mask)
                     and int.from_bytes(bytes.fromhex(mask), "little") == int(self.allowed, 16),
                     "STATIC_SELF_AFFINITY_MASK")
            self.pending = None
            self.successes += 1
        self.calls += 1
        self.last_seq = row["seq"]
        self.last_end = row["boottime_ns"]

    def require_complete(self):
        _require(self.successes > 0 and self.pending is None, "STATIC_SELF_AFFINITY_INCOMPLETE")


_HANDLERS = '''        elif kind == "SELF_AFFINITY_ENTER" and capget:
            _fields(event, affinity_fields)
            tid, call = entered(event, 123)
            _require(tid == leader and executed and file_operation is None and not seen_nonces
                     and not counters["reads_entered"] and tasks[tid]["stop"] is call["entry"]
                     and events[index - 2]["kind"] == "ALL_STOP", "STATIC_SELF_AFFINITY_ORDER")
            affinity.enter(event, call["entry"], maps_reader)
            call["operation"], file_operation = event, tid
            counters["self_affinity_entered"] += 1
        elif kind == "SELF_AFFINITY_EXIT" and capget:
            _fields(event, affinity_fields | {"exit_seq", "result", "mask_hex"})
            held_epoch(event["epoch"])
            tid = _uint(event["pid"], 1, (1 << 31) - 1)
            call = tasks[leader]["call"]
            _require(tid == leader == file_operation and call is not None and call.get("exit") is not None
                     and call["exit"] is tasks[tid]["stop"] and call["operation"]["kind"] == "SELF_AFFINITY_ENTER"
                     and events[index - 2]["kind"] == "ALL_STOP" and events[index - 4]["kind"] == "RESUME",
                     "STATIC_SELF_AFFINITY_EXIT_JOIN")
            affinity.finish(event, call["operation"], call["exit"])
            completed_calls.add(event["call_id"])
            tasks[tid]["call"], file_operation = None, None
            counters["self_affinity_exited"] += 1
            counters["self_affinity_successes"] = affinity.successes
'''


def project_replay(raw):
    """Version the pinned managed reader without adding any ordinary syscalls."""
    _require(type(raw) is bytes and sha256(raw).hexdigest() == _TEMPLATE, "STATIC_SELF_AFFINITY_TEMPLATE")

    def replace(before, after):
        nonlocal raw
        needle = before.encode("ascii")
        _require(raw.count(needle) == 1, "STATIC_SELF_AFFINITY_PROJECTION")
        raw = raw.replace(needle, after.encode("ascii"))

    for name in ("observation", "replay"):
        prefix = "aragorn/static-task-node-source-" + name
        replace(prefix + "/v4", prefix + "/v5")
    init = "        maps_reader = SelfMapsReplay(expected_worker)"
    replace(init, init + '''
        from .pi_core_task_self_affinity_verify import SelfAffinityReplay, _FIELDS as affinity_fields
        affinity = SelfAffinityReplay()
        counters.update(self_affinity_entered=0, self_affinity_exited=0, self_affinity_successes=0)''')
    replace("number in {90, 220, 435}", "number in {90, 123, 220, 435}")
    entry = "                             (number == 90 and capget and executed and tid == leader and not seen_nonces),"
    replace(entry, '''                             (number == 123 and capget and executed and tid == leader and not seen_nonces
                              and maps_reader.last is not None and not counters["reads_entered"]) or
''' + entry)
    replace("                    if number == 90:", '''                    if number == 123:
                        _require(operation is not None and operation["kind"] == "SELF_AFFINITY_ENTER"
                                 and tid == file_operation, "STATIC_SELF_AFFINITY_UNATTESTED_EXIT")
                        call["exit"] = event
                    elif number == 90:''')
    dispatch = '        elif kind == "SELF_MAPS_ENTER" and capget:'
    replace(dispatch, _HANDLERS + dispatch)
    reads = '        elif kind in {"READ_ENTER", "LOADER_READ_ENTER", "IO_ENTER"}:'
    replace(reads, reads + '''
            if capget and kind == "READ_ENTER":
                affinity.require_complete()''')
    challenge = '                _require(index == len(events) and maps_reader.last is not None'
    replace(challenge, '''                affinity.require_complete()
                _require(affinity.last_end < issued
                         and affinity.calls == counters["self_affinity_entered"] == counters["self_affinity_exited"],
                         "STATIC_SELF_AFFINITY_SEPARATE_CHALLENGE")
''' + challenge)
    outputs = "verified_self_maps_calls=maps_reader.calls,verified_self_maps_bytes=maps_reader.total"
    replace(outputs, outputs + ",verified_self_affinity_calls=affinity.calls,"
            "verified_self_affinity_successes=affinity.successes")
    return raw
