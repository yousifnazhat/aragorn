"""One observation on the original fixed worker. Never send a task or accept a caller PID."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import stat
import time

from . import pi_core_node_source_observer as node, pi_core_source_observer as source
from . import pi_core_task_gate_stop_reader as sites, pi_core_task_owner_roles as roles
from .oci_worker_protocol import canonical_digest, canonical_json
from .pi_core_state_admission import _need, _same
from .pi_core_task_tracer_lifetime import _StaticSession


REFUSAL_LIMIT = 128 << 10


class _CaptureSession(_StaticSession, node._NodeSession):
    """Reuse the existing Linux reader, not its transient launch authority or command queue."""
    def __init__(self, life, held):
        from .pi_core_task_readonly_owner import _ReadOnlyOwner
        _need(type(held) is _ReadOnlyOwner and held._lifetime is life and held.source_binding is life._intake,
              "original read-only owner required")
        super().__init__(life)
        self._held = held
        self.operation_deadline = held._deadline - 2
        self.cleanup_deadline = held._deadline
        self._budget()
        self.epoch, self.internal_fds, self.stdio = 0, {}, {}
        self._created_pair = None
        self.gate_release_seen = False
        self._refused_stop = None
        self._in_challenge = False

    def _handle(self, event, deadline):
        try:
            if event.get("syscall")==90 and event["op"]=="ENTRY" and getattr(self._held,"capget_profile_digest",None):
                from . import pi_core_task_capget
                return pi_core_task_capget.capture(self,event,deadline)
            return super()._handle(event,deadline)
        except BaseException:
            # Keep the innermost failed stop, rather than guessing from the latest wait.
            if self._refused_stop is None:
                self._refused_stop = event
            raise

    def _challenge(self, **challenge):
        self._in_challenge = True
        try:
            return super()._challenge(**challenge)
        finally:
            self._in_challenge = False

    def snapshot(self):
        raw=super().snapshot()
        if pin:=getattr(self._held,"capget_profile_digest",None):
            from . import pi_core_task_capget
            raw.update(schema=pi_core_task_capget.SCHEMA,capget_profile_digest=pin)
        return raw

    def _refusal_raw(self, original, error):
        events = self.observer._events
        _need(len(events)<=source.MAX_EVENTS,"unbounded refusal trace")
        failed = self._refused_stop
        if failed is not None:
            seq = failed["seq"]
            _need(0<seq<=len(events) and events[seq-1] is failed and failed["kind"]=="STOP",
                  "failed stop not in original reader")
        stops = [r for r in events if r["kind"]=="STOP"]
        keep = {r["seq"] for r in stops[-16:]}
        if failed is not None:
            keep.add(failed["seq"])
        link = getattr(self._held._exec_handler,"proof",None)
        # Preserve the original wait and interpretation even after they leave the tail.
        keep.update(r["seq"] for r in events if r["kind"]=="EXEC" or r["kind"]=="STOP" and r["event"]==4)
        rows = [r for r in events if r["seq"] in keep]
        pin=getattr(self._held,"capget_profile_digest",None)
        extra={}
        if pin:
            # Keep the first complete query, plus a distinct currently refused query, if any.
            complete=next((r for r in events if r["kind"]=="CAPGET_EXIT"),None)
            if complete:
                keep.update(range(complete["call_id"],complete["seq"]+1))
            if failed and failed.get("syscall")==90:
                keep.update(range(failed["seq"],min(len(events)+1,failed["seq"]+12)))
            rows=[r for r in events if r["seq"] in keep]
            extra={"capget_profile_digest":pin}
        raw = canonical_json(dict(schema="aragorn/static-task-capture-refusal/v1",status="REFUSED_INCOMPLETE",
            binding=original,reason=str(error)[:256],error_type=type(error).__name__,consumed_exec=link,
            failed_stop_seq=failed["seq"] if failed is not None else None,events=rows,
            total_events=len(events),total_stops=len(stops),selection=("exec-capget-and-failed-stop-plus-last-16-stops"
            if pin else "exec-and-failed-stop-plus-last-16-stops"),**extra))
        _need(len(raw)<=REFUSAL_LIMIT,"refusal sidecar byte bound exceeded")
        return raw

    @contextmanager
    def retaining_refusals(self, kernel, original, sink):
        try:
            yield
        except BaseException as error:
            # No successful snapshot, additional wait or resume. Preserve the acquisition error
            # even if storage or the separate, mandatory attempt to retire the original fails.
            try:
                if sink is not None:
                    sink(self._refusal_raw(original,error))
            except BaseException as secondary:
                error.add_note("refusal retention failed: "+type(secondary).__name__+": "+str(secondary)[:128])
            try:
                self.retire_original(kernel)
            except BaseException as secondary:
                error.add_note("worker retirement failed: "+type(secondary).__name__+": "+str(secondary)[:128])
            raise
        else:
            self.retire_original(kernel)

    def _tid_identity(self, tid):
        # Only members of the originally held worker may supply events; never inspect a caller PID.
        w, o = self.owned.worker, self.observer
        with ExitStack() as stack:
            fs = roles.kernel
            task = fs._proc_child(stack,self.owned._proc,"task",os.O_RDONLY|os.O_DIRECTORY,self.owned._mount)
            _, p = fs._role(stack,task,tid,self.owned._mount)
            def read(name, size):
                return fs._read(p,name,size,self.owned._mount,self.operation_deadline)
            status = read("status",65536)
            ticks, _, _, _, cred = fs._parse_subject(read("stat",8192),status,tid,tgid=w["pid"])
            fs._limited(cred)
            _need((cred["uid"],cred["gid"]) == (w["uid"],w["gid"])
                  and re.findall(rb"^TracerPid:[ \t]*([0-9]+)$",status,re.M) == [str(o._thread).encode()]
                  and read("cgroup",8192) == ("0::"+w["cgroup"]+"\n").encode()
                  and roles.sensor._namespace(stack,p,"mnt",self.owned._mount) ==
                      roles.sensor._namespace(stack,self.owned._proc,"mnt",self.owned._mount),
                  "fixed reader lost thread credentials, tracer or namespace")
            return ticks

    def _channel(self, fd, duplicate):
        # No workload input or root-socket reads are needed for this observation.
        # Only the existing reader's verified /dev/null or its privately held internal fds.
        ident = node._fd_identity(duplicate)
        _need(not stat.S_ISSOCK(ident["mode"]) or tuple(ident.values()) in self.internal_fds,
              "observation-only worker attempted an external socket read")
        return super()._channel(fd, duplicate)

    def _resume(self, tid, request="SYSCALL"):
        _need(tid in self.tasks and self.tasks[tid]["joined"], "unknown fixed worker thread")
        self._budget()
        self._held._custody()
        self._budget()
        return super()._resume(tid,request)

    def _peek(self, tid, address, size):
        # Only the current staged syscall's structural fields, never a diagnostic memory API.
        call = self.tasks.get(tid,{}).get("call")
        if self._created_pair != (tid,address,size):
            _need(call is not None and (
                call["nr"] in (65,69) and (address,size)==(call["args"][1],call["args"][2]*16)
                or call["nr"]==435 and (address,size)==tuple(call["args"][:2]) and size in {64,80,88}
            ), "unbound fixed worker ABI read")
        return super()._peek(tid,address,size)

    def _created(self, tid, call, result, error, deadline):
        if call["nr"] in (59,199) and not error:
            self._created_pair = (tid,call["args"][0 if call["nr"]==59 else 3],8)
        try:
            return super()._created(tid,call,result,error,deadline)
        finally:
            self._created_pair = None

    def prepare(self, installed, scope):
        o = self.observer
        self.profile = node.validate_node_profile(json.loads(installed.profile_raw))
        _same(self.profile["required_sources"],[source.ENTRY_PATH],"different fixed required source")
        o._bindings = {**self.profile["pins"],"runtime_digest":self._held.runtime_digest,
                       "deployment_digest":self._held.deployment_digest,"profile_digest":canonical_digest(self.profile)}
        o._sources = json.loads(installed.source_inventory_raw)["sources"]
        self.loaders = json.loads(installed.loader_inventory_raw)["loaders"]
        self.loader_fds = {}
        for rows,target,maximum in ((o._sources,o._source_fds,source.MAX_FILE),
                (self.loaders,self.loader_fds,source.process._MAX_EXECUTABLE_BYTES)):
            for row in rows:
                path = row["path"]
                fd = target.get(path)
                if fd is None:
                    fd = source._open_view(self.owned.pid,Path(path))
                    scope.callback(os.close,fd)
                    target[path] = fd
                _need(row["readonly_view"] is True and node._readonly(fd,maximum) == row["identity"],
                      "installed read-only object changed before capture")
                if rows is o._sources:
                    o._ranges[path] = []

    def wait_final(self):
        self._held._custody()
        self.owned.guard(phase="stopped",deadline=self.operation_deadline)
        self._budget()
        signal.pidfd_send_signal(self.owned.pidfd,signal.SIGCONT)
        # SIGCONT is sent once only. Receipt issuance waits for the *second* real PC.
        while True:
            self._budget()
            proc,mount = self.owned._proc,self.owned._mount
            status = roles.kernel._read(proc,"status",65536,mount,self.operation_deadline)
            if re.search(rb"^State:[ \t]+T\b",status,re.M):
                raw = roles.kernel._read(proc,"syscall",256,mount,self.operation_deadline)
                site, _, _ = sites._site(raw,self.owned.pid)
                if site == "final":
                    self._held.observe_final_gate_stop()
                    return
            time.sleep(0.001)

    def arm_final(self, kernel):
        pid = self.owned.pid
        self.tasks[pid]["stopped"] = False
        self._event("ARMED",tasks=[pid],options=source.OPTIONS,gate_identity=self.observer._executable_identities["gate"])
        kernel.ptrace(source._INTERRUPT,pid)
        while not self._wait_one(pid):
            self._budget()
            time.sleep(0.0003)
        event = self.pending_events.pop()
        _need(event["event"] == 128 and event["op"] == "NONE" and (event["status"] >> 8 & 255) in {5,19},
              "fixed gate initial tracing stop missing")
        self._held.authorize_node_transition(self.observer)
        self._barrier(self.operation_deadline)
        rows = []
        for fd in (0,1,2):
            dup = self._duplicate(fd)
            info = os.fstat(dup)
            _need(stat.S_ISCHR(info.st_mode) and info.st_rdev == os.makedev(1,3),"unexpected fixed worker stdio")
            ident = self.stdio[fd] = node._fd_identity(dup)
            rows.append(dict(fd=fd,identity=ident,rdev=info.st_rdev))
        self._event("STDIO",descriptors=rows,epoch=self.epoch)

    def retire_original(self, kernel):
        # Never detach or resume a pending operation. A trapped EXIT is already irreversible.
        self.stopping = True
        pidfd = self.owned.pidfd
        try:
            signal.pidfd_send_signal(pidfd,signal.SIGKILL)
        except ProcessLookupError:
            pass
        poll = select.poll()
        poll.register(pidfd,select.POLLIN)
        tids = set(self.tasks)
        while tids or not poll.poll(0):
            self._budget(self.cleanup_deadline)
            progress = False
            for tid in tuple(tids):
                try:
                    seen, status = os.waitpid(tid,os.WNOHANG|0x40000000)
                except ChildProcessError:
                    tids.remove(tid)
                    continue
                if not seen:
                    continue
                progress = True
                _need(seen==tid,"wrong worker retirement wait")
                if os.WIFSIGNALED(status) or os.WIFEXITED(status):
                    tids.remove(tid)
                elif os.WIFSTOPPED(status) and status>>16==6:
                    kernel.ptrace(7,tid)
            if not progress:
                time.sleep(0.0005)
        _need(not self.observer._close_attempted,"ambiguous observer descriptor cleanup")
        while self.observer._fds:
            self._close_duplicate(self.observer._fds[-1])


def capture_static_entry(held, *, payload_raw, retain_refusal=None):
    """Return raw evidence and the independently nominated replay inputs, never an acceptance verdict."""
    from .pi_core_task_readonly_owner import _ReadOnlyOwner
    _need(type(held) is _ReadOnlyOwner,"observation-only owner required")
    held._custody()
    intake = held.source_binding
    original = intake.receipt()
    installed = intake.prepare_installed_inventory(payload_raw)
    s = held._lifetime._bind(held)
    o = s.observer
    with ExitStack() as scope:
        s.prepare(installed,scope)
        s.wait_final()
        s.owned.guard(phase="stopped",deadline=held._deadline)
        kernel = source._Kernel()
        # No externally supplied PID; this is the original, still-stopped fixed executable.
        held._custody()
        s._budget()
        kernel.ptrace(source._SEIZE,s.owned.pid,0,source.OPTIONS)
        with s.retaining_refusals(kernel,original,retain_refusal):
            s.arm_final(kernel)
            while not s._complete():
                s._budget()
                if not s._pump(held._deadline):
                    time.sleep(0.0002)
            held._lifetime.require_active(o)
            held._custody()
            nonce=(held.capget_challenge_nonce if getattr(held,"capget_profile_digest",None) else secrets.token_hex(32))
            _need(type(nonce) is str and re.fullmatch("[0-9a-f]{64}",nonce),"missing independently nominated health nonce")
            issued = source._tick()
            challenge = dict(nonce=nonce,issued_ns=issued,deadline_ns=issued+source.CHALLENGE_NS)
            s._challenge(**challenge)
            boundary = source._tick()
            records = held.entry_replay_records(o)
            raw = canonical_json(s.snapshot())
            held._custody()
            _need(source._tick()-boundary <= 200_000_000,"fixed observation expired before handoff")
            origin = original["files"][str(source.GATE_PATH)]["identity"]
            return dict(observation_raw=raw, records=records, replay_inputs=dict(
                expected_bindings=dict(o._bindings),expected_worker=original["worker"],expected_clock=original["clock"],
                expected_gate_identity=origin,expected_profile_raw=installed.profile_raw,
                source_inventory_raw=installed.source_inventory_raw,loader_inventory_raw=installed.loader_inventory_raw,
                expected_root_peer=[os.getpid(),0,0],expected_root_endpoints=[sock.getsockname() for sock in held.listeners.values()],
                expected_challenge=challenge,boundary_boottime_ns=boundary))
