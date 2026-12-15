"""Offline consistency of a private, pinned refusal. Never authorization or health.

The host supplies the sidecar pin and the independently retained claim, boot,
worker and release expectations. A selected tail is not a complete trace.
"""
import re
import stat

from .oci_worker_protocol import canonical_digest
from .pi_core_node_source_observation_verify import _COMMON, _STOP, _result, _tasks
from .pi_core_restricted_profile import GATE_PATH, NODE_ARGV
from .pi_core_source_observation_verify import (
    _clock, _digest, _document, _fields, _identity, _pin, _require, _same, _uint, _worker,
)
from .pi_core_task_entry_replay import _GROUP_LAUNCH, _GROUP_WORKER_UNIT, _PINS, _UNIT, _UNIT_PATH


def _binding(value, worker, clock, ticket, claim, node):
    _fields(value, {"schema", "observation", "claim_digest", "ticket_digest", "worker", "clock",
                    "files", "gate_argv_hex", "node_argv_hex", "launch_profile_digest"})
    _same(value["worker"], _worker(worker), "REFUSAL_WORKER")
    _same(value["clock"], _clock(clock), "REFUSAL_CLOCK")
    argv = ("\0".join(NODE_ARGV) + "\0").encode()
    _require(value["schema"] == "aragorn/static-task-source-binding/v2"
             and value["observation"] == "STOPPED_BINDING_ONLY"
             and value["ticket_digest"] == _pin(ticket) and value["claim_digest"] == _pin(claim)
             and value["launch_profile_digest"] == _GROUP_LAUNCH
             and worker["unit"] == _UNIT and worker["cgroup"] == "/system.slice/" + _UNIT
             and value["node_argv_hex"] == argv.hex()
             and value["gate_argv_hex"] == (GATE_PATH.encode() + b"\0" + argv).hex(), "REFUSAL_BINDING")
    pins = {**_PINS, _UNIT_PATH: _GROUP_WORKER_UNIT, NODE_ARGV[0]: _pin(node)}
    files = _fields(value["files"], pins)
    for path, pin in pins.items():
        item = _fields(files[path], {"digest", "identity"})
        _require(item["digest"] == pin, "REFUSAL_RELEASE")
        _identity(item["identity"])


def _stop(row):
    _fields(row, _COMMON | _STOP)
    _uint(row["pid"], 1, (1 << 31) - 1)
    _uint(row["start_ticks"], 1)
    status = _uint(row["status"], maximum=(1 << 32) - 1)
    event = _uint(row["event"])
    _require(status & 255 == 127 and event == status >> 16, "REFUSAL_WAIT")
    if event:
        _require(event in (3, 4, 6, 128) and (status >> 8 & 255 == 5 or event == 128 and status >> 8 & 255 == 19)
                 and row["op"] == "NONE" and row["syscall"] is row["args"] is row["result"] is row["is_error"] is None,
                 "REFUSAL_EVENT_STOP")
        if event == 128:
            _require(row["event_message"] is None, "REFUSAL_INTERRUPT")
        else:
            _uint(row["event_message"])
    else:
        _require(status == 0x857f and row["event_message"] is None, "REFUSAL_SYSCALL")
        if row["op"] == "ENTRY":
            _uint(row["syscall"])
            _require(type(row["args"]) is list and len(row["args"]) == 6
                     and row["result"] is row["is_error"] is None, "REFUSAL_ENTRY")
            for arg in row["args"]:
                _uint(arg, maximum=(1 << 64) - 1)
        else:
            _require(row["op"] == "EXIT" and row["syscall"] is row["args"] is None, "REFUSAL_EXIT")
            _result(row["result"], row["is_error"])


def _trace(doc, detail, worker, node):
    total = _uint(doc["total_events"], 1, 4096)
    stop_count = _uint(doc["total_stops"], 1, total)
    failed = _uint(doc["failed_stop_seq"], 1, total - 1)
    rows = doc["events"]
    _require(type(rows) is list and 0 < len(rows) <= total, "REFUSAL_EVENT_BOUND")
    leader, ticks = worker["pid"], worker["start_ticks"]
    by_seq, latest, generations = {}, {}, {leader: ticks}
    sequence = timestamp = stops = 0
    exec_stops, interpretations = [], []
    for row in rows:
        _require(type(row) is dict and _COMMON <= row.keys(), "REFUSAL_EVENT")
        sequence = _uint(row["seq"], sequence + 1, total)
        timestamp = _uint(row["boottime_ns"], timestamp)
        by_seq[sequence] = row
        if row["kind"] == "STOP":
            _stop(row)
            tid = row["pid"]
            _require(generations.setdefault(tid, row["start_ticks"]) == row["start_ticks"], "REFUSAL_GENERATION")
            latest[tid] = sequence
            stops += 1
            if row["event"] == 4:
                exec_stops.append(row)
        elif row["kind"] == "EXEC":
            _fields(row, _COMMON | {"pid", "digest"})
            interpretations.append(row)
        else:
            # The host separately replays the retained self-capget interval.
            _require(row["kind"] in ("ALL_STOP", "CAPGET_ENTER", "CAPGET_EXIT", "RESUME"), "REFUSAL_EVENT_KIND")
    _require(min(16, stop_count) <= stops <= stop_count <= total - len(rows) + stops, "REFUSAL_STOP_COUNT")
    link = _fields(doc["consumed_exec"], {"schema", "stop_seq", "stop_digest", "exec_digest"})
    _pin(link["exec_digest"])
    _require(len(exec_stops) == len(interpretations) == 1, "REFUSAL_EXEC_COUNT")
    wait, interpreted = exec_stops[0], interpretations[0]
    _require(link["schema"] == "aragorn/static-task-consumed-exec/v1"
             and _uint(link["stop_seq"], 1) == wait["seq"] and link["stop_digest"] == canonical_digest(wait)
             and wait["pid"] == wait["event_message"] == leader and wait["status"] == 0x4057f
             and wait["seq"] + 1 == interpreted["seq"] < failed and _uint(interpreted["pid"], 1) == leader
             and interpreted["digest"] == node, "REFUSAL_EXEC_JOIN")
    _require(sequence == total and total - failed <= 64 and all(
        by_seq.get(i, {}).get("kind") == "STOP" for i in range(failed, total)), "REFUSAL_STOP_GAP_OR_RESUME")
    read = by_seq[failed]
    _require(read["pid"] == leader and read["op"] == "ENTRY" and read["syscall"] == 63
             and read["args"][0] == _uint(detail["fd"], 0, (1 << 31) - 1)
             and read["args"][2] == _uint(detail["count"], 0, 16 << 20)
             and canonical_digest(read) == detail["stop_digest"], "REFUSAL_READ_JOIN")
    barrier = _fields(by_seq[total], _COMMON | {"epoch", "tasks", "stop_seqs"})
    _require(barrier["kind"] == "ALL_STOP" and canonical_digest(barrier) == detail["barrier_digest"],
             "REFUSAL_BARRIER")
    _uint(barrier["epoch"], 1, total)
    tasks = _tasks(barrier["tasks"])
    links = barrier["stop_seqs"]
    _require(type(links) is list and len(tasks) == len(links), "REFUSAL_STOP_INVENTORY")
    for tid, seq in zip(tasks, links):
        _require(_uint(seq, 1, total-1) == latest.get(tid) and tasks[tid] == generations[tid],
                 "REFUSAL_HELD_GENERATION")
    _require(tasks.get(leader) == ticks and latest[leader] == failed
             and set(range(failed, total)) <= set(links), "REFUSAL_UNHELD_STOP")


def _object(detail, pid):
    held = _fields(detail["held"], {"dev", "ino", "rdev", "mnt_id", "mode", "uid", "gid",
                                      "nlink", "size", "fs_type", "readonly"})
    _same(held, detail["confirmed"], "REFUSAL_OBJECT_CHANGED")
    for name in ("dev", "rdev"):
        _require(type(held[name]) is str and re.fullmatch(r"(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9})", held[name]),
                 "REFUSAL_DEVICE")
        for part in held[name].split(":"):
            _uint(int(part), maximum=(1 << 32)-1)
    for name in ("ino", "mnt_id"):
        _uint(held[name], 1, (1 << 64) - 1)
    for name in ("uid", "gid", "nlink"):
        _uint(held[name], maximum=(1 << 32) - 1)
    _uint(held["fs_type"], 1)
    _uint(held["size"])
    mode = _uint(held["mode"], maximum=0xffff)
    _require(stat.S_ISREG(mode) and held["rdev"] == "0:0" and type(held["readonly"]) is bool, "REFUSAL_REGULAR_ONLY")
    failed = [name for name, bad in (
        ("owner", held["uid"] != 0 or held["gid"] != 0), ("links", held["nlink"] != 1),
        ("mode", mode & 0o7022), ("size", held["size"] > 256 << 20), ("mount", not held["readonly"]),
    ) if bad]
    _require(failed and failed == detail["failed"], "REFUSAL_PREDICATES")
    if held["fs_type"] == 0x9fa0:
        _same(detail["worker_maps"], dict(pid=pid, proc_mnt_id=held["mnt_id"], identity=held), "REFUSAL_SELF_MAPS")
        return "/proc/self/maps"
    _require(detail["worker_maps"] is None, "REFUSAL_FOREIGN_MAPS")
    return "unclassified regular file"


def verify_refused_read(data, *, expected_digest, expected_worker, expected_clock, expected_ticket,
                        expected_claim, expected_profile, expected_node):
    """Recheck the failed operation only; never treat the diagnostic as a successful trace."""
    _require(type(data) is bytes and 0 < len(data) <= 128 << 10 and _digest(data) == _pin(expected_digest),
             "REFUSAL_RAW_PIN")
    doc = _fields(_document(data), {"schema", "status", "binding", "reason", "error_type", "consumed_exec",
                  "failed_stop_seq", "events", "total_events", "total_stops", "selection", "capget_profile_digest",
                  "refused_read"})
    _require(doc["schema"] == "aragorn/static-task-capture-refusal/v2" and doc["status"] == "REFUSED_INCOMPLETE"
             and doc["selection"] == "exec-capget-and-failed-stop-plus-last-16-stops-and-read-barrier"
             and doc["reason"] == "NODE_FILE_NOT_PROTECTED_READONLY_VIEW"
             and doc["error_type"] == "PiSourceObserverError"
             and doc["capget_profile_digest"] == _pin(expected_profile), "REFUSAL_SCOPE")
    detail = _fields(doc["refused_read"], {"fd", "count", "stop_digest", "barrier_digest", "binding_digest",
                                          "held", "confirmed", "worker_maps", "failed"})
    _binding(doc["binding"], expected_worker, expected_clock, expected_ticket, expected_claim, expected_node)
    _require(canonical_digest(doc["binding"]) == detail["binding_digest"], "REFUSAL_BINDING_DIGEST")
    _trace(doc, detail, expected_worker, expected_node)
    pid = expected_worker["pid"]
    return dict(pid=pid, start_ticks=expected_worker["start_ticks"], stop_seq=doc["failed_stop_seq"],
                fd=detail["fd"], count=detail["count"], object=_object(detail, pid), failed=detail["failed"],
                entrypoint_read_verified=False, fresh_health_verified=False, phase3_qualified=False)
