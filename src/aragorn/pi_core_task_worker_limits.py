"""Read only the original fixed worker's two cgroup2 startup limits, in libuv order."""
from contextlib import ExitStack
import fcntl
import json
import os
import re

from . import pi_core_node_source_observer as node, pi_core_task_capget_profile as profile
from . import pi_core_task_refused_read as diag, pi_core_task_owner_roles as roles
from .oci_worker_protocol import canonical_json
from .pi_core_state_admission import _need, _same
from .pi_core_task_self_cgroup import _frame


SCHEMA = "aragorn/static-task-node-source-observation/v7"
_NAMES = ("memory.max", "memory.high")
_CGROUP2 = 0x63677270


def _origin(rows, pid, fd, address):
    """The pinned libuv has separate membership, filename and uint64 buffers."""
    memberships = [r for r in rows if r["kind"] == "SELF_CGROUP_EXIT"]
    done = [r for r in rows if r["kind"] == "WORKER_LIMIT_EXIT"]
    _need(1 <= len(memberships) <= 4 and len(done) // 2 == len(memberships)-1
          and not any(r["kind"] in ("READ_ENTER", "CHALLENGE") for r in rows), "not limit startup")
    member = memberships[-1]
    index = len(done) % 2
    prior = done[-1] if index else member
    _need(member["pid"] == pid and address == member["address"] - 32 and
          (not index or prior["membership_seq"] == member["seq"]), "wrong limit destination")
    stops = [r for r in rows if r["kind"] == "STOP" and r["pid"] == pid]
    _need(len(stops) >= 4, "missing limit preamble")
    close, closed, opened, got = stops[-4:]
    _need(close["seq"] > prior["seq"] and close["op"] == "ENTRY" and close["syscall"] == 57
          and close["args"][0] == prior["fd"] and closed["op"] == "EXIT"
          and closed["is_error"] is False and closed["result"] == 0
          and opened["op"] == "ENTRY" and opened["syscall"] == 56
          and opened["args"][:3] == [(1 << 64)-100, member["address"]+1024, 524288]
          and got["op"] == "EXIT" and got["result"] == fd and got["is_error"] is False,
          "not the pinned close and open")
    return member, _NAMES[index], opened["seq"], done


def _format(data):
    _need(data == b"max\n" or (re.fullmatch(rb"(0|[1-9][0-9]{0,19})\n", data)
                               and int(data) < 1 << 64), "invalid cgroup limit")
    return data


def _independent(stack, owned, name, held):
    """Open from the held root, never via the tracee's description, fd number or pathname."""
    fs = roles.kernel
    _need(name in _NAMES and owned.worker["unit"] == roles.WORKER
          and owned.worker["cgroup"] == "/system.slice/" + roles.WORKER, "different limit unit")
    parent = fs._magic(stack, owned._proc, "root", os.O_PATH | os.O_DIRECTORY, owned._mount)
    for part in ("sys", "fs", "cgroup"):
        parent = fs._pin(stack, parent, part, directory=True)
    mount = fs._stat(parent)["mnt_id"]
    _need(fs._filesystem(parent) == _CGROUP2 and mount == held["mnt_id"], "wrong limit mount")
    for part in ("system.slice", roles.WORKER):
        parent = fs._proc_child(stack, parent, part, os.O_PATH | os.O_DIRECTORY, mount)
    path = fs._proc_child(stack, parent, name, os.O_PATH, mount)
    _same(diag._sample(path), held, "not the expected worker limit")
    witness = fs._proc_child(stack, parent, name, os.O_RDONLY | os.O_NONBLOCK, mount)
    sample = diag._sample(witness)
    _same(sample, held, "limit changed during open")
    value = _format(os.read(witness, 32))
    _need(os.read(witness, 1) == b"", "partial cgroup limit")
    _same(diag._sample(witness), held, "limit changed during observation")
    return dict(unit=roles.WORKER, name=name, identity=sample), value

def _check(held, member, name, done):
    _need(held["fs_type"] == _CGROUP2 and held["readonly"] is True and held["mode"] == 0o100644
          and held["uid"] == held["gid"] == held["size"] == 0 and held["nlink"] == 1
          and held["rdev"] == "0:0" and held["ino"] > 0 and held["mnt_id"] > 0
          and held["dev"] != member["held"]["dev"] and held["mnt_id"] != member["held"]["mnt_id"],
          "not a protected cgroup2 limit")
    for r in done:
        other = r["held"]
        _need((held["dev"], held["mnt_id"]) == (other["dev"], other["mnt_id"])
              and (held["ino"] == other["ino"]) == (r["name"] == name), "changed or aliased limit")
        if r["name"] == name:
            _same(held, other, "limit identity changed")


def _complete(rows):
    members = [r["seq"] for r in rows if r["kind"] == "SELF_CGROUP_EXIT"]
    limits = [(r["membership_seq"], r["name"]) for r in rows if r["kind"] == "WORKER_LIMIT_EXIT"]
    _need(0 < len(members) <= 4 and limits == [(i, name) for i in members for name in _NAMES]
          and len(limits) == sum(r["kind"] == "WORKER_LIMIT_ENTER" for r in rows),
          "incomplete worker limits")


class WorkerLimits:
    def _file_read(self, tid, call, deadline):
        before = tuple(self.observer._fds)
        try:
            return super()._file_read(tid, call, deadline)
        except node.base.PiSourceObserverError as error:
            detail = self._denied_file
            if (str(error) != "NODE_UNCLASSIFIED_REGULAR_READ" or detail is None or call["nr"] != 63
                    or tid != self.owned.pid or call["args"][2] != 31 or detail["held"]["fs_type"] != _CGROUP2):
                raise
        self._read_limit(tid, call, deadline, before, detail)

    def _read_limit(self, tid, call, deadline, before, detail):
        o, w = self.observer, self.owned
        fd, address, count = call["args"][:3]
        first, check = o._fds[-2:]
        frame = detail["stop_digest"], detail["barrier_digest"]
        _need(getattr(profile, "WORKER_LIMITS_SCHEMA", None) == SCHEMA
              and self._held.capget_profile_digest == profile.PROFILE_DIGEST
              and self._held_read(tid, call, deadline) == frame
              and tuple(o._fds) == (*before, first, check) and first not in before and check not in before
              and first != check and self._same_description(first, check) and fd >= 3
              and not fcntl.fcntl(first, fcntl.F_GETFL) & (os.O_ACCMODE | os.O_PATH)
              and os.lseek(first, 0, os.SEEK_CUR) == 0, "limit custody or access")
        member, name, opened, done = _origin(o._events[:call["seq"]-1], tid, fd, address)
        held = detail["held"]
        _same(held, detail["confirmed"], "limit copies differ")
        _check(held, member, name, done)
        stack = _frame(w, address, deadline)
        _same(stack, member["buffer_map"], "membership stack changed")
        # The independent open stays alive across the original read. Never
        # advance the shared offset or read a controller through a duplicate.
        with ExitStack() as scope:
            witness, value = _independent(scope, w, name, held)
            _need(all(r["limit_hex"] == value.hex() for r in done if r["name"] == name),
                  "limit changed on reopen")
            _need(self._held_read(tid, call, deadline) == frame, "limit entry changed")
            fields = dict(pid=tid, call_id=call["seq"], open_seq=opened, membership_seq=member["seq"],
                          fd=fd, count=count, address=address, name=name, buffer_map=stack, limit_hex=value.hex())
            self._event("WORKER_LIMIT_ENTER", **fields, epoch=self.epoch, offset=0, worker_limit=witness,
                        held=held, confirmed=detail["confirmed"])
            self._denied_file = None
            stop = self._exclusive_exit(tid, call, deadline)
            self._affinity_held(stop, deadline)
            size = stop["result"]
            _need(stop["op"] == "EXIT" and type(size) is int and size == len(value) and stop["is_error"] is False,
                  "incomplete worker limit delivery")
            fresh = self._duplicate(fd)
            _need(self._same_description(first, fresh) and os.lseek(fresh, 0, os.SEEK_CUR) == size,
                  "worker limit description or offset changed")
            after, confirmed = diag._sample(first), diag._sample(fresh)
            _same(after, held, "limit changed on exit")
            _same(confirmed, held, "limit duplicate changed on exit")
            _same(_frame(w, address, deadline), stack, "limit stack changed")
            second, current = _independent(scope, w, name, held)
            _same(second, witness, "worker limit replaced")
            _need(current == value, "limit value changed")
            returned = node._NodeSession._peek(self, tid, address, size)
            _need(returned == value, "worker limit bytes differ")
            self._budget(deadline)
            self._event("WORKER_LIMIT_EXIT", **fields, epoch=self.epoch, offset=size, worker_limit=second,
                        held=after, confirmed=confirmed, result=size, exit_seq=stop["seq"],
                        delivered_hex=returned.hex())
        for duplicate in (check, fresh, first):
            self._close_duplicate(duplicate)

    def _event(self, kind, **fields):
        if kind in {"READ_ENTER", "CHALLENGE"} or (kind == "SELF_CGROUP_ENTER" and
                any(r["kind"] == "SELF_CGROUP_EXIT" for r in self.observer._events)):
            _complete(self.observer._events)
        return super()._event(kind, **fields)

    def snapshot(self):
        raw = super().snapshot()
        _complete(raw["events"])
        done = [r for r in raw["events"] if r["kind"] == "WORKER_LIMIT_EXIT"]
        raw["schema"] = SCHEMA
        raw["accounting"].update(worker_limit_entered=len(done), worker_limit_exited=len(done),
                                 worker_limit_bytes=sum(r["result"] for r in done))
        return raw

    def _refusal_raw(self, original, error):
        raw = super()._refusal_raw(original, error)
        rows = self.observer._events
        limits = [r for r in rows if r["kind"] == "WORKER_LIMIT_ENTER"]
        if not limits:
            return raw
        doc = json.loads(raw)
        keep = {r["seq"] for r in doc["events"]}
        for item in limits:
            # Include the actual close/open stops as well as the two barriers.
            stops = [r["seq"] for r in rows[:item["call_id"]-1] if r["kind"] == "STOP"
                     and r["pid"] == item["pid"]]
            keep.update(range(stops[-4], item["seq"]+5))
        doc.update(schema="aragorn/static-task-capture-refusal/worker-limits-v1",
                   selection=doc["selection"] + "-and-limit-reads",
                   events=[r for r in rows if r["seq"] in keep])
        excerpt = canonical_json(doc)
        return excerpt if len(excerpt) <= 128 << 10 else raw
