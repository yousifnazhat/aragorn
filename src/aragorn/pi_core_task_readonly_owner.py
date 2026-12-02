"""One protected fixed-worker observation on a named local boot. No task ticket or handoff."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import threading

from . import pi_core_task_owner as task, pi_core_task_owner_roles as roles
from . import pi_core_task_group_launch_profile as launch
from .oci_worker_protocol import canonical_digest, canonical_json
from .pi_core_coordinator_entry import _Inputs
from .pi_core_state_admission import _keys, _need, _pin, _same
from .pi_core_task_installed_inventory import PAYLOAD_SHA256
from .pi_core_task_observer_binding import bind_static_worker
from .pi_core_task_static_source import _Intake

RELEASE = Path("/etc/aragorn/approvals/fixed-worker-observation-only.json")
SCOPE = "FIXED_ORIGINAL_ENTRY_READ_AND_HEALTH_NO_TASK"
IMAGE = "sha256:3d8db37fa9a8a0c8676dfc0ee3eb41fd0049d66cb055a792bddc8f4123443ae1"
RUNTIME = "sha256:b4c9e04a9076375bfdc7514a2378096f52601c6933e9f79fdf99301477ef43b1"
SELF_CAPGET_GRANT = "aragorn/local-fixed-worker-observation/v2"


def observation_deployment(*, self_capget):
    deployment=dict(image_digest=IMAGE,launch_profile_digest=launch.PROFILE_DIGEST,
                    base_payload_digest="sha256:"+PAYLOAD_SHA256)
    if self_capget:
        from .pi_core_task_capget_profile import PROFILE_DIGEST
        deployment["capture_profile_digest"]=PROFILE_DIGEST
    return deployment


def capget_nonce(grant):
    """Independent private challenge nomination. The clock starts only after the full read."""
    _need(grant["schema"]==SELF_CAPGET_GRANT,"different challenge scope")
    return canonical_digest(dict(domain="aragorn/local-capget-health-nonce/v1",
                                 observation_id=grant["observation_id"],boot_id=grant["boot_id"]))[7:]


def read_grant(inputs, release_pin):
    _need(type(inputs) is _Inputs and os.geteuid() == os.getegid() == 0, "protected observer manager required")
    g = inputs.read(RELEASE, _pin(release_pin), 4096)
    _keys(g, ("schema", "scope", "deployment", "boot_id", "observation_id", "claim_directory",
              "not_before_unix_ns", "expires_unix_ns"))
    _need(g["schema"] in ("aragorn/local-fixed-worker-observation/v1",SELF_CAPGET_GRANT) and g["scope"] == SCOPE
          and isinstance(g["observation_id"], str) and re.fullmatch("[0-9a-f]{64}", g["observation_id"])
          and g["boot_id"] == Path("/proc/sys/kernel/random/boot_id").read_text("ascii").strip(),
          "wrong observation scope, nonce or boot")
    _same(g["deployment"], observation_deployment(self_capget=g["schema"]==SELF_CAPGET_GRANT),
          "different observation deployment")
    task.ledger._window(g,inputs.deadline)
    inputs.guard()
    return g


class _ReadOnlyOwner(task._Task):
    """Reuse the ordered gate and exec checks. This grant cannot release either task channel."""
    def release(self, *args, **kwargs):
        raise ValueError("observation only: no task authority")
    measure = guard = release
    runtime_digest = RUNTIME


def _fixed_peers(stack, deadline):
    root,mount = roles.kernel._proc(stack)
    records = {}
    for unit in (roles.WORKER, roles.binding._TASK):
        show = roles.binding._show(roles.binding._unit_show(unit,deadline))
        pid = int(show["MainPID"])
        roles.binding._invocation(show["InvocationID"])
        _need(pid > 1 and show == roles.binding._active(unit,pid,show["InvocationID"],
              "/usr/lib/systemd/system/"+unit), "fixed role inactive or replaced")
        _,proc = roles.kernel._role(stack,root,pid,mount)
        raw = roles.kernel._read(proc,"stat",8192,mount,deadline)
        status = roles.kernel._read(proc,"status",65536,mount,deadline)
        ticks,_,_,_,c = roles.kernel._parse_subject(raw,status,pid)
        peer = [pid,c["uid"],c["gid"]]
        _need(roles._bound_process(peer,raw,status,stopped=True)==ticks,"fixed role is not stopped")
        records[unit] = (peer,ticks,show["InvocationID"])
    return records


@contextmanager
def hold_readonly_owner(*,inputs,release_pin,publish):
    g = read_grant(inputs,release_pin)
    deadline = inputs.deadline
    with ExitStack() as stack:
        peers = _fixed_peers(stack,deadline)
        p,s = peers[roles.WORKER],peers[roles.binding._TASK]
        mgr = [os.getpid(),0,0]
        _need(all(len(set(x)) == 3 for x in zip(mgr,p[0],s[0])) and p[2]!=s[2],"fixed roles overlap")
        clock = dict(clock_id="CLOCK_BOOTTIME",boot_id=g["boot_id"],
                     time_namespace_inode=os.stat("/proc/self/ns/time").st_ino)
        n = dict(clock=clock,manager_peer=mgr,pi_peer=p[0],service_peer=s[0],service_invocation_id=s[2],
                 service_code=roles.group_service_code())
        store,storage = stack.enter_context(task._ledger(g,{"clock":clock},deadline))
        read = stack.enter_context(roles._observe_held(g,n,p[2],deadline))
        holder = roles._Held(read,(os.getpid(),threading.get_native_id(),0,0),deadline)
        stack.callback(setattr,holder,"_read",None)
        r = holder.record
        _need(r.get("launch_profile_digest")==launch.PROFILE_DIGEST and (r["worker"]["start_ticks"],
              r["service"]["start_ticks"])==(p[1],s[1]),"different fixed launch or generation")
        slot = dict(schema="aragorn/observation-slot/v1",boot_id=g["boot_id"],observation_id=g["observation_id"])
        claim = dict(schema="aragorn/observation-only-claim/v1",roles=r,slot=slot,
                     commitment_digest=canonical_digest(slot),ticket_digest=release_pin)
        spent,raw = stack.enter_context(task._prepared_attempt_claim(store,claim))
        _need(raw==canonical_json(claim),"different durable observation claim")
        def authority():
            inputs.guard()
            storage()
            spent()
            task.ledger._window(g,deadline)
        authority()
        subject = stack.enter_context(bind_static_worker(holder,deadline=deadline))
        intake = _Intake(subject,claim,deadline)
        life = task.StaticTracerLifetime(intake,deadline=deadline)
        stack.callback(life.retire)
        gates = task.GateStops(intake,deadline=deadline)
        stack.callback(gates.close)
        listeners,channels = publish(p[0][2],s[0][2])
        def guard():
            authority()
            channels()
        guard()
        holder.guard(stopped=True)
        gates.published()
        guard()
        # Deliberately supply no task, service listener, activation or measurement context.
        h = _ReadOnlyOwner(stack,None,None,deadline,holder,guard,None,intake,gates,life)
        h.deployment_digest = canonical_digest(g["deployment"])
        h.capget_profile_digest = g["deployment"].get("capture_profile_digest")
        if h.capget_profile_digest:
            h.capget_challenge_nonce = capget_nonce(g)
        h.listeners = listeners
        try:
            yield h
        finally:
            with h._phase_lock:
                h._phase="CLOSED"
            intake.observer._state="CLOSED"
