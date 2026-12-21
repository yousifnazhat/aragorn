"""Managed Linux startup only: the original leader's numeric procfs membership file."""
from contextlib import ExitStack
import fcntl
import json
import os
import re

from . import pi_core_node_source_observer as node, pi_core_task_capget_profile as profile
from . import pi_core_task_owner_roles as roles, pi_core_task_refused_read as diag
from .oci_worker_protocol import canonical_digest, canonical_json
from .pi_core_state_admission import _need, _same


SCHEMA = "aragorn/static-task-node-source-observation/v6"
_GROUP = "/system.slice/" + roles.WORKER
_RECORD = ("0::" + _GROUP + "\n").encode("ascii")
_SIZE = 1023


def _candidate(w):
    """Lookup through the held root, without following a worker-selected name or opening for data."""
    fs = roles.kernel
    with ExitStack() as stack:
        root = fs._magic(stack, w._proc, "root", os.O_PATH | os.O_DIRECTORY, w._mount)
        proc = fs._pin(stack, root, "proc", directory=True)
        _need(fs._filesystem(proc) == diag._PROC, "worker procfs required")
        mount = fs._stat(proc)["mnt_id"]
        directory = fs._proc_child(stack, proc, str(w.pid), os.O_PATH | os.O_DIRECTORY, mount)
        fd = fs._proc_child(stack, directory, "cgroup", os.O_PATH, mount)
        return dict(pid=w.pid, proc_mnt_id=mount, identity=diag._sample(fd))


def _frame(w, address, deadline):
    """The worker and its protected observer must agree on the cgroup namespace."""
    fs = roles.kernel
    with ExitStack() as stack:
        root, mount = fs._proc(stack)
        _, manager = fs._role(stack, root, os.getpid(), mount)
        _need(mount == w._mount and roles.sensor._namespace(stack, manager, "cgroup", mount) ==
              roles.sensor._namespace(stack, w._proc, "cgroup", mount), "different cgroup namespace")
    _need((w.worker["unit"], w.worker["cgroup"]) == (roles.WORKER, _GROUP) and
          fs._read(w._proc, "cgroup", 8192, w._mount, deadline) == _RECORD, "worker membership changed")
    rows = [row for row in fs._read(w._proc, "maps", 1 << 20, w._mount, deadline).splitlines()
            if row.endswith(b" [stack]")]
    _need(len(rows) == 1 and len(rows[0]) <= 256, "ambiguous cgroup read stack")
    pair = re.fullmatch(rb"([0-9a-f]{1,16})-([0-9a-f]{1,16}) rw-p 0{8,16} 00:00 0 +\[stack\]", rows[0])
    _need(pair and type(address) is int and not address % 8, "invalid cgroup read buffer")
    lo, hi = (int(v, 16) for v in pair.groups())
    _need(0 < lo <= address < address + _SIZE <= hi < 2**63 and not (lo | hi) % 4096,
          "cgroup buffer outside private stack")
    return rows[0].decode("ascii")


def _object(held, confirmed, witness, maps, worker):
    _need(held["fs_type"] == diag._PROC and held["mode"] == 0o100444 and held["size"] == 0
          and held["nlink"] == 1 and held["rdev"] == "0:0" and held["readonly"] is False
          and (held["uid"], held["gid"]) == (worker["uid"], worker["gid"])
          and min(worker["uid"], worker["gid"]) > 0 and held["dev"] == maps["dev"]
          and held["mnt_id"] == maps["mnt_id"] and held["ino"] != maps["ino"], "not a distinct worker proc file")
    _same(held, confirmed, "cgroup duplicate differs")
    _same(witness, dict(pid=worker["pid"], proc_mnt_id=held["mnt_id"], identity=held),
          "not the original worker cgroup file")


def _limit_witness(owned, held):
    """Metadata only, after refusal. Never authorize a cgroup controller file."""
    if held["fs_type"] != 0x63677270:  # cgroup2
        return None
    fs = roles.kernel
    with ExitStack() as stack:
        parent = fs._magic(stack, owned._proc, "root", os.O_PATH | os.O_DIRECTORY, owned._mount)
        for name in ("sys", "fs", "cgroup", "system.slice", roles.WORKER):
            parent = fs._pin(stack, parent, name, directory=True)
        _need(fs._filesystem(parent) == held["fs_type"] and fs._stat(parent)["mnt_id"] == held["mnt_id"],
              "different controller mount")
        for name in ("memory.max", "memory.high"):
            witness = diag._sample(fs._pin(stack, parent, name))
            if witness == held:
                return dict(unit=roles.WORKER, name=name, identity=witness)
    return None


def _origin(rows, pid, fd):
    maps = [r for r in rows if r["kind"] == "SELF_MAPS_EXIT"]
    queries = [r for r in rows if r["kind"] == "SELF_AFFINITY_EXIT"]
    done = [r for r in rows if r["kind"] == "SELF_CGROUP_EXIT"]
    stops = [r for r in rows if r["kind"] == "STOP" and r["pid"] == pid]
    _need(maps and queries and queries[-1]["result"] > 0 and len(done) < 4 and len(stops) >= 2
          and not any(r["kind"] in ("READ_ENTER", "CHALLENGE") for r in rows), "not cgroup startup")
    opened, got = stops[-2:]
    _need(opened["op"] == "ENTRY" and opened["syscall"] == 56 and opened["args"][0] == (1 << 64)-100
          and opened["args"][2] == 524288 and opened["seq"] > queries[-1]["seq"]
          and (not done or opened["seq"] > done[-1]["seq"]) and got["op"] == "EXIT"
          and got["result"] == fd and got["is_error"] is False, "missing fresh cgroup open")
    return opened["seq"], maps[-1]["held"], done


class SelfCgroup:
    """Invoked only after the frozen regular-file guard and held-duplicate diagnosis."""

    def _read_maps(self, tid, call, deadline, detail):
        fd, address, count = call["args"][:3]
        if count != _SIZE:
            return super()._read_maps(tid, call, deadline, detail)
        o, w = self.observer, self.owned
        rows = o._events
        _need(getattr(profile, "SELF_CGROUP_SCHEMA", None) == SCHEMA
              and self._held.capget_profile_digest == profile.PROFILE_DIGEST and fd >= 3
              and (detail["fd"], detail["count"]) == (fd, count)
              and detail["binding_digest"] == self._life.binding_digest
              and detail["stop_digest"] == canonical_digest(rows[call["seq"]-1])
              and detail["barrier_digest"] == canonical_digest(rows[-1]), "unbound cgroup read")
        opened, maps, done = _origin(rows[:call["seq"]-1], tid, fd)
        candidate = _candidate(w)
        self._cgroup_candidate = candidate
        held = detail["held"]
        _object(held, detail["confirmed"], candidate, maps, w.worker)
        if done:
            _same(held, done[-1]["held"], "different cgroup object on reopen")
        first, check = o._fds[-2:]
        _need(not fcntl.fcntl(first, fcntl.F_GETFL) & (os.O_ACCMODE | getattr(os, "O_PATH", 0))
              and os.lseek(first, 0, os.SEEK_CUR) == 0, "cgroup access or offset")
        stack = _frame(w, address, deadline)
        _need(self._held_read(tid, call, deadline) == (detail["stop_digest"], detail["barrier_digest"]),
              "cgroup entry changed")
        fields = dict(pid=tid, call_id=call["seq"], open_seq=opened, fd=fd, address=address, count=count, buffer_map=stack)
        self._event("SELF_CGROUP_ENTER", **fields, epoch=self.epoch, offset=0,
                    held=held, confirmed=detail["confirmed"], worker_cgroup=candidate)
        self._diagnostic = self._cgroup_candidate = None
        stop = self._exclusive_exit(tid, call, deadline)
        self._affinity_held(stop, deadline)
        size = stop["result"]
        _need(stop["op"] == "EXIT" and type(size) is int and size == len(_RECORD)
              and stop["is_error"] is False, "incomplete cgroup read")
        fresh = self._duplicate(fd)
        _need(self._same_description(first, fresh) and os.lseek(fresh, 0, os.SEEK_CUR) == size,
              "cgroup description or offset changed")
        after = dict(held=diag._sample(first), confirmed=diag._sample(fresh), worker_cgroup=_candidate(w))
        _object(after["held"], after["confirmed"], after["worker_cgroup"], maps, w.worker)
        _same(after["held"], held, "cgroup file changed")
        _need(_frame(w, address, deadline) == stack, "cgroup destination changed")
        # Read only the confirmed syscall result at the original stopped leader's buffer.
        data = node._NodeSession._peek(self, tid, address, size)
        _need(data == _RECORD, "unexpected cgroup delivery")
        self._budget(deadline)
        self._event("SELF_CGROUP_EXIT", **fields, **after, epoch=self.epoch, offset=size, result=size,
                    exit_seq=stop["seq"], delivered_hex=data.hex())
        for duplicate in (check, fresh, first):
            self._close_duplicate(duplicate)

    def _event(self, kind, **fields):
        if kind == "READ_ENTER":
            _need(any(r["kind"] == "SELF_CGROUP_EXIT" for r in self.observer._events),
                  "source before confirmed cgroup delivery")
        return super()._event(kind, **fields)

    def snapshot(self):
        raw = super().snapshot()
        entered = sum(r["kind"] == "SELF_CGROUP_ENTER" for r in raw["events"])
        done = [r for r in raw["events"] if r["kind"] == "SELF_CGROUP_EXIT"]
        _need(0 < entered == len(done) <= 4, "incomplete cgroup trace")
        raw["schema"] = SCHEMA
        raw["accounting"].update(self_cgroup_entered=entered, self_cgroup_exited=len(done),
                                 self_cgroup_bytes=sum(r["result"] for r in done))
        return raw

    def _file_read(self, tid, call, deadline):
        self._cgroup_candidate = self._denied_file = None
        before = tuple(self.observer._fds)
        try:
            return super()._file_read(tid, call, deadline)
        except node.base.PiSourceObserverError as error:
            # A root-owned read-only file may fail *after* _readonly. Preserve
            # only structural evidence; never read it, or turn a refusal into a grant.
            if str(error) == "NODE_UNCLASSIFIED_REGULAR_READ" and call["nr"] == 63 and tid == self.owned.pid:
                try:
                    frame = self._held_read(tid, call, deadline)
                    first = self.observer._fds[-1]
                    _need(tuple(self.observer._fds) == before + (first,) and first not in before,
                          "missing denied duplicate")
                    second = self._duplicate(call["args"][0])
                    _need(self._same_description(first, second), "different denied descriptor")
                    a, b = diag._sample(first), diag._sample(second)
                    _same(a, b, "denied identity changed")
                    _need(self._held_read(tid, call, deadline) == frame, "denied stop changed")
                    self._denied_file = dict(held=a, confirmed=b, stop_digest=frame[0], barrier_digest=frame[1])
                except Exception as exc:
                    error.add_note("denied identity not confirmed: " + type(exc).__name__)
            raise

    def _refusal_raw(self, original, error):
        """Bounded refusal excerpts are never accepted by the complete v6 replay."""
        raw = super()._refusal_raw(original, error)
        rows = self.observer._events
        doc = json.loads(raw)
        keep = {r["seq"] for r in doc["events"]}
        entries = [r for r in rows if r["kind"] == "SELF_CGROUP_ENTER"]
        for entry in entries:
            keep.update(range(entry["open_seq"], entry["seq"]+5))
        detail = getattr(self, "_diagnostic", None) or getattr(self, "_denied_file", None)
        if detail and self._refused_stop and rows[-1]["kind"] == "ALL_STOP" and (
                canonical_digest(self._refused_stop) == detail["stop_digest"]
                and canonical_digest(rows[-1]) == detail["barrier_digest"]):
            doc["denied_identity"] = detail
            doc["candidate"] = self._cgroup_candidate
            keep.update(rows[-1]["stop_seqs"])
            keep.add(rows[-1]["seq"])
            try:
                doc["denied_controller"] = _limit_witness(self.owned, detail["held"])
            except Exception:
                doc["denied_controller"] = None
        if not entries and "denied_identity" not in doc:
            return raw
        # v2 file refusals have their own selection, without the startup excerpts.
        if doc["schema"] == "aragorn/static-task-capture-refusal/v2":
            for r in rows:
                if r["kind"] in ("SELF_AFFINITY_EXIT", "SELF_MAPS_EXIT"):
                    keep.update(range(r["call_id"], r["seq"]+1))
        doc.update(schema="aragorn/static-task-capture-refusal/self-cgroup-v1",
                   selection=doc["selection"] + "-and-startup-reads",
                   events=[r for r in rows if r["seq"] in keep])
        excerpt = canonical_json(doc)
        return excerpt if len(excerpt) <= 128 << 10 else raw
