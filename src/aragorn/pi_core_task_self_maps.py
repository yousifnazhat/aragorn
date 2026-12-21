"""Fixed ARM64 Node startup only. The observer never copies process map contents."""
import fcntl
import json
import os

from . import pi_core_task_capget_profile as profile, pi_core_task_refused_read as diag
from .oci_worker_protocol import canonical_digest, canonical_json
from .pi_core_state_admission import _need, _same


SCHEMA = "aragorn/static-task-node-source-observation/v4"
_CHUNK, _MAX_READS, _MAX_STREAMS = 1024, 128, 4


def _stream(events, tid, call, fd, previous):
    """Bind a new stream to the retained libc stack query, never to an FD number alone."""
    stops = [r for r in events[:call["seq"]-1] if r["kind"] == "STOP" and r["pid"] == tid]
    if previous and stops[-1]["seq"] == previous["exit_seq"]:
        _need(previous["fd"] == fd and previous["result"] > 0, "maps stream changed or exhausted")
        return previous["open_seq"], previous["offset"]
    _need(len(stops) >= 6, "missing self-maps startup sequence")
    opened, got, limit, ok, check, valid = stops[-6:]
    _need(all(row["op"] == "ENTRY" for row in (opened, limit, check))
          and all(row["op"] == "EXIT" and row["is_error"] is False for row in (got, ok, valid))
          and opened["syscall"] == 56 and opened["args"][0] == (1 << 64) - 100
          and opened["args"][2] == 0x80000 and got["result"] == fd
          and limit["syscall"] == 261 and limit["args"][:3] == [0, 3, 0] and ok["result"] == 0
          and check["syscall"] == 79 and check["args"][0] == fd and check["args"][3] == 4096
          and valid["result"] == 0, "not the pinned libc startup sequence")
    _need(any(r["kind"] == "CAPGET_EXIT" and r["pid"] == tid for r in events[:opened["seq"]-1]),
          "startup before self-capget")
    return opened["seq"], 0


def _check_object(sample, worker):
    held = sample["held"]
    _need(held["fs_type"] == 0x9fa0 and held["mode"] == 0o100444 and held["nlink"] == 1
          and held["size"] == 0 and held["readonly"] is False and held["rdev"] == "0:0"
          and (held["uid"], held["gid"]) == (worker["uid"], worker["gid"])
          and min(worker["uid"], worker["gid"]) > 0, "not worker-owned kernel maps")
    _same(sample["confirmed"], held, "maps duplicate differs")
    _same(sample["worker_maps"], dict(pid=worker["pid"], proc_mnt_id=held["mnt_id"], identity=held),
          "not this worker's maps object")


class SelfMaps:
    """Only installed ahead of the signed diagnostic mixin in the v4 projection."""

    def _file_read(self, tid, call, deadline):
        self._diagnostic = None
        try:
            return super()._file_read(tid, call, deadline)
        except diag.source.PiSourceObserverError as error:
            detail = self._diagnostic
            # The existing reader already stopped every thread, held the exact
            # failed duplicate, and rechecked its description and generation.
            if (str(error) != diag._REASON or detail is None or detail["worker_maps"] is None
                    or detail["failed"] != ["owner", "mount"] or tid != self.owned.pid
                    or call["nr"] != 63 or self._in_challenge or self.stopping):
                raise
        self._read_maps(tid, call, deadline, detail)

    def _read_maps(self, tid, call, deadline, detail):
        o, w = self.observer, self.owned.worker
        events, (fd, count) = o._events, (call["args"][0], call["args"][2])
        _need(getattr(profile, "SELF_MAPS_SCHEMA", None) == SCHEMA
              and self._held.capget_profile_digest == profile.PROFILE_DIGEST and count == _CHUNK
              and fd >= 3 and (detail["fd"], detail["count"]) == (fd, count)
              and detail["binding_digest"] == self._life.binding_digest
              and detail["stop_digest"] == canonical_digest(events[call["seq"]-1])
              and detail["barrier_digest"] == canonical_digest(events[-1])
              and not any(r["kind"] in ("READ_ENTER", "CHALLENGE") for r in events),
              "self-maps scope or startup window")
        _check_object(detail, w)
        completed = [r for r in events if r["kind"] == "SELF_MAPS_EXIT"]
        _need(len(completed) < _MAX_READS, "self-maps read budget")
        previous = completed[-1] if completed else None
        opened, offset = _stream(events, tid, call, fd, previous)
        first, check = o._fds[-2:]
        flags = fcntl.fcntl(first, fcntl.F_GETFL)
        _need(not flags & (os.O_ACCMODE | getattr(os, "O_PATH", 0))
              and os.lseek(first, 0, os.SEEK_CUR) == offset, "maps access or offset changed")
        if previous:
            _same(previous["held"], detail["held"], "new maps identity during startup")
        if previous and opened == previous["open_seq"]:
            _need(self._same_description(self._maps_anchor, first), "reopened maps stream")
        else:
            _need(len({r["open_seq"] for r in completed}) < _MAX_STREAMS, "self-maps stream budget")
            if previous:
                self._close_duplicate(self._maps_anchor)
            self._maps_anchor = first
        fields = dict(pid=tid, call_id=call["seq"], open_seq=opened, fd=fd, count=count)
        self._event("SELF_MAPS_ENTER", **fields, epoch=self.epoch, offset=offset,
                    **{k: detail[k] for k in ("held", "confirmed", "worker_maps")})
        self._diagnostic = None
        stop = self._exclusive_exit(tid, call, deadline)
        result = stop["result"]
        _need(stop["is_error"] is False and type(result) is int and 0 <= result <= count
              and stop["start_ticks"] == w["start_ticks"] and self.tasks[tid]["stop_seq"] == stop["seq"]
              and self.tasks[tid]["stopped"], "incomplete self-maps read")
        fresh = self._duplicate(fd)
        _need(self._same_description(first, fresh) and os.lseek(fresh, 0, os.SEEK_CUR) == offset + result,
              "maps description or progress changed")
        after = dict(held=diag._sample(first), confirmed=diag._sample(fresh), worker_maps=diag._worker_maps(self.owned))
        _check_object(after, w)
        _same(after["held"], detail["held"], "self-maps changed during read")
        self._held._custody()
        self._life.require_active(o)
        self._budget(deadline)
        self._event("SELF_MAPS_EXIT", **fields, **after, epoch=self.epoch, offset=offset+result,
                    result=result, exit_seq=stop["seq"])
        # Keep only the stream anchor until a new stream or original retirement.
        for duplicate in (check, fresh, first):
            if duplicate != self._maps_anchor:
                self._close_duplicate(duplicate)

    def _refusal_raw(self, original, error):
        """Keep bounded diagnostic excerpts on a later refusal, never a partial pass."""
        raw = super()._refusal_raw(original, error)
        rows = self.observer._events
        completed = [r for r in rows if r["kind"] == "SELF_MAPS_EXIT"]
        if not completed:
            return raw
        doc = json.loads(raw)
        if doc["schema"] != "aragorn/static-task-capture-refusal/v1":
            return raw  # Preserve a diagnostic for a different refused file in full.
        keep = {r["seq"] for r in doc["events"]}
        keep.update(range(completed[0]["open_seq"], completed[0]["seq"]+1))
        keep.update(range(completed[-1]["call_id"], completed[-1]["seq"]+1))
        doc.update(schema="aragorn/static-task-capture-refusal/self-maps-v1",
                   selection=doc["selection"] + "-and-first-last-maps",
                   events=[r for r in rows if r["seq"] in keep])
        excerpt = canonical_json(doc)
        return excerpt if len(excerpt) <= 128 << 10 else raw

    def snapshot(self):
        raw = super().snapshot()
        rows = raw["events"]
        reads = [r for r in rows if r["kind"] == "SELF_MAPS_EXIT"]
        entered = sum(r["kind"] == "SELF_MAPS_ENTER" for r in rows)
        _need(0 < entered == len(reads) <= _MAX_READS and raw["capget_profile_digest"] == profile.PROFILE_DIGEST,
              "missing or incomplete startup reads")
        raw["schema"] = SCHEMA
        raw["accounting"].update(self_maps_entered=entered, self_maps_exited=len(reads),
                                 self_maps_bytes=sum(r["result"] for r in reads))
        return raw
