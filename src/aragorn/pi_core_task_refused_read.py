"""Refusal-only annotation. Never read the target, resume a task or authorize a syscall."""
from contextlib import ExitStack
import json
import os
import stat
import threading

from . import pi_core_source_observer as source, pi_core_stopped_mask_view as kernel
from .oci_worker_protocol import canonical_digest, canonical_json
from .pi_core_state_admission import _need, _same


_REASON = "NODE_FILE_NOT_PROTECTED_READONLY_VIEW"
_PROC = 0x9fa0


def _sample(fd):
    row = kernel._stat(fd, owner=True)
    info = os.fstat(fd)
    _need(stat.S_ISREG(info.st_mode) and row["mode"] == info.st_mode
          and row["dev"] == f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"
          and row["ino"] == info.st_ino and row["rdev"] == "0:0"
          and (row["uid"], row["gid"]) == (info.st_uid, info.st_gid),
          "refused regular file identity changed")
    return dict(row, nlink=info.st_nlink, size=info.st_size, fs_type=kernel._filesystem(fd),
                readonly=bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY))


def _worker_maps(owned):
    # Resolve a fixed candidate in the held worker's view. No target-derived
    # paths, symlink text, maps bytes, or inspector-relative /proc/self.
    with ExitStack() as stack:
        root = kernel._magic(stack, owned._proc, "root", os.O_PATH | os.O_DIRECTORY, owned._mount)
        proc = kernel._pin(stack, root, "proc", directory=True)
        _need(kernel._filesystem(proc) == _PROC, "worker procfs required")
        mount = kernel._stat(proc)["mnt_id"]
        directory = kernel._proc_child(stack, proc, str(owned.pid), os.O_PATH | os.O_DIRECTORY, mount)
        maps = kernel._proc_child(stack, directory, "maps", os.O_PATH, mount)
        return dict(pid=owned.pid, proc_mnt_id=mount, identity=_sample(maps))


class RefusedRead:
    def _held_read(self, tid, call, deadline):
        o, w = self.observer, self.owned
        self._budget(deadline)
        _need(threading.current_thread() is self.thread and o._thread == self.thread.native_id
              and not self.stopping and not self._in_challenge and not o._close_attempted
              and o._attached and o._executed and o._node_session is self and o._owned is w
              and o._pidfd == w.pidfd and self._held._lifetime is self._life
              and tid == w.pid == w.worker["pid"] and self.tasks[tid]["call"] is call
              and self.tasks[tid]["start_ticks"] == w.worker["start_ticks"]
              and self.tasks[tid]["stop_seq"] == call["seq"], "not the original held read")
        self._held._custody()
        self._life.require_active(o)
        tids = self._inventory()
        stop, barrier = o._events[call["seq"] - 1], o._events[-1]
        _need(stop["seq"] == call["seq"] and stop["kind"] == "STOP" and stop["pid"] == tid
              and stop["start_ticks"] == w.worker["start_ticks"] and stop["status"] == 0x857f
              and stop["op"] == "ENTRY" and stop["event"] == 0 and stop["syscall"] == call["nr"] == 63
              and stop["args"] == call["args"] and barrier["kind"] == "ALL_STOP"
              and barrier["epoch"] == self.epoch and barrier["seq"] == len(o._events)
              and tids == sorted(self.tasks) and all(t["stopped"] and t["joined"] for t in self.tasks.values())
              and barrier["tasks"] == [dict(pid=i, start_ticks=self.tasks[i]["start_ticks"]) for i in tids]
              and barrier["stop_seqs"] == [self.tasks[i]["stop_seq"] for i in tids],
              "refused read lost its all-stop barrier")
        self._budget(deadline)
        return canonical_digest(stop), canonical_digest(barrier)

    def _diagnose(self, tid, call, deadline, prior):
        stops = self._held_read(tid, call, deadline)
        fds = self.observer._fds
        _need(tuple(fds[:-1]) == prior and len(fds) == len(prior) + 1 and fds[-1] not in prior,
              "missing refused duplicate")
        held = fds[-1]
        first = _sample(held)
        witness = _worker_maps(self.owned) if first["fs_type"] == _PROC else None
        fd, count = call["args"][0], call["args"][2]
        confirm = self._duplicate(fd)
        _need(tuple(fds) == (*prior, held, confirm) and confirm != held and confirm not in prior
              and self._same_description(held, confirm), "refused descriptor replaced")
        second = _sample(confirm)
        _same(first, second, "refused file metadata changed")
        _need(stops == self._held_read(tid, call, deadline), "refusal changed during observation")
        failed = [name for name, bad in (
            ("owner", first["uid"] != 0 or first["gid"] != 0), ("links", first["nlink"] != 1),
            ("mode", first["mode"] & 0o7022), ("size", not 0 <= first["size"] <= source.process._MAX_EXECUTABLE_BYTES),
            ("mount", not first["readonly"]),
        ) if bad]
        _need(failed, "original refusal not explained")
        return dict(fd=fd, count=count, stop_digest=stops[0], barrier_digest=stops[1],
                    binding_digest=self._life.binding_digest, held=first, confirmed=second,
                    worker_maps=witness, failed=failed)

    def _file_read(self, tid, call, deadline):
        prior = tuple(self.observer._fds)
        try:
            return super()._file_read(tid, call, deadline)
        except source.PiSourceObserverError as error:
            if str(error) == _REASON and call["nr"] == 63 and tid == self.owned.pid:
                try:
                    self._diagnostic = self._diagnose(tid, call, deadline, prior)
                except Exception as exc:
                    error.add_note("held read unverified: " + type(exc).__name__ + ": " + str(exc)[:96])
            raise

    def _refusal_raw(self, original, error):
        raw = super()._refusal_raw(original, error)
        detail = getattr(self, "_diagnostic", None)
        if detail is None or str(error) != _REASON:
            return raw
        try:
            doc = json.loads(raw)
            events = self.observer._events
            barrier = events[-1]
            _need(canonical_digest(original) == detail["binding_digest"]
                  and canonical_digest(self._refused_stop) == detail["stop_digest"]
                  and canonical_digest(barrier) == detail["barrier_digest"]
                  and doc["selection"] == "exec-capget-and-failed-stop-plus-last-16-stops",
                  "refusal binding changed")
            keep = {row["seq"] for row in doc["events"]} | set(barrier["stop_seqs"])
            doc.update(schema="aragorn/static-task-capture-refusal/v2", refused_read=detail,
                       selection=doc["selection"] + "-and-read-barrier",
                       events=[r for r in events if r["seq"] in keep or r["seq"] >= doc["failed_stop_seq"]])
            enriched = canonical_json(doc)
            _need(len(enriched) <= 128 << 10, "refusal sidecar byte bound exceeded")
            return enriched
        except Exception as exc:
            error.add_note("held read retention failed: " + type(exc).__name__)
            return raw
