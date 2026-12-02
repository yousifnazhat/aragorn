"""One guest-root observation on the fixed local units. No task, network or PID argument."""
from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import time

SRC = Path("/opt/aragorn/src")
PYTHON = Path("/opt/aragorn-cpython/bin/python3.12")
UNIT_DIR = Path("/usr/lib/systemd/system")
OUT = Path("/var/lib/aragorn-observation-output")
PAYLOAD = Path("/etc/aragorn/approvals/fixed-task-installed-payload.json")
WS, SS = "aragorn-pi-task-worker.service", "aragorn-pi-task.service"
UNITS = (WS, SS)
ENV = {"PATH":"/usr/sbin:/usr/bin","LANG":"C","LC_ALL":"C","SYSTEMD_COLORS":"0","SYSTEMD_PAGER":"cat"}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def emit(**record):
    print(json.dumps(record,sort_keys=True),flush=True)


def command(*args, timeout=3):
    r = subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,env=ENV,timeout=timeout,check=False)
    need(not r.returncode and len(r.stdout)<1<<18, f"{Path(args[0]).name} {args[1]} refused ({r.returncode})")
    return r.stdout


def isolated():
    for version in ("-4","-6"):
        routes = json.loads(command("/usr/sbin/ip","-j",version,"route","show","table","all"))
        need(not any(r.get("dst") in ("default","::/0","0.0.0.0/0") and
                     r.get("type","unicast") not in ("unreachable","blackhole","prohibit") for r in routes),
             "guest has default network route")
    rows = Path("/proc/self/mountinfo").read_bytes().splitlines()
    forbidden = {b"virtiofs",b"9p",b"nfs",b"nfs4",b"vboxsf",b"smb3",b"cifs",b"hgfs",b"fuse",b"fuseblk"}
    need(rows and all((kind:=row.split(b" - ",1)[1].split()[0]) not in forbidden and not kind.startswith(b"fuse.")
                      for row in rows),"guest has shared or network filesystem")


def safe_parents(path):
    for p in (path,*path.parents):
        s = p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0 and not s.st_mode&0o022,"unsafe directory: "+str(p))


def pinned(path,pin,maximum,*,readonly=True):
    safe_parents(path.parent)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC),"rb") as f:
        a = os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_uid==a.st_gid==0 and
             not a.st_mode&0o7222 and 0<a.st_size<=maximum and
             (not readonly or os.fstatvfs(f.fileno()).f_flag&os.ST_RDONLY),"unsafe file: "+str(path))
        raw = f.read(a.st_size+1)
        b = os.fstat(f.fileno())
        need(len(raw)==a.st_size and a.st_ctime_ns==b.st_ctime_ns and os.path.samestat(a,path.lstat()) and
             "sha256:"+sha256(raw).hexdigest()==pin,"file does not match signed pin: "+str(path))
        return raw


def save(name,raw):
    with (OUT/name).open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(OUT,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def show(unit):
    return gb._show(gb._unit_show(unit,time.monotonic()+3))


def retired(r):
    return r["ActiveState"] in {"inactive","failed"} and r["MainPID"]==r["ControlPID"]=="0" and not r["ControlGroup"]


def capture_pidfd(unit, stack):
    r = show(unit)
    need(r["Id"]==unit and r["FragmentPath"]==str(UNIT_DIR/unit) and not r["DropInPaths"] and
         r["NeedDaemonReload"]=="no" and r["ActiveState"]=="active" and int(r["MainPID"])>1 and
         re.fullmatch("[a-f0-9]{32}",r["InvocationID"]) and int(r["InvocationID"],16),unit+" failed before custody: "+r["ActiveState"])
    pid = int(r["MainPID"])
    fd = os.pidfd_open(pid)
    stack.callback(os.close,fd)
    need(show(unit)==r and Path(f"/proc/{pid}/cgroup").read_text()=="0::/system.slice/"+unit+"\n","changed first unit generation")
    return pid,fd,r["InvocationID"]


def first(unit,identity,deadline):
    pid,fd,inv = identity
    with ExitStack() as s:
        root,mount = roles.kernel._proc(s)
        _,p = roles.kernel._role(s,root,pid,mount)
        read = lambda n,limit: roles.kernel._read(p,n,limit,mount,deadline)
        while time.monotonic()<deadline:
            raw,status = read("stat",8192),read("status",65536)
            ticks,_,states,threads,cred = roles.kernel._parse_subject(raw,status,pid)
            if states==("T","T"):
                break
            time.sleep(.015)
        else:
            raise ValueError(unit+" did not reach first stop")
        record = dict(unit=unit,pid=pid,start_ticks=ticks,invocation=inv,threads=threads,
                      credentials=cred,time_namespace=roles.sensor._namespace(s,p,"time",mount))
        emit(first_stop_sample=record)
        roles._bound_process([pid,cred["uid"],cred["gid"]],raw,status,stopped=True)
        roles._bound_unit(unit,pid,inv,read("cgroup",8192),gb._unit_show(unit,deadline))
        gb.native.process.require_live_pidfd(fd)
        if unit==WS:
            gate = roles._view(s,pid,str(roles.sources.GATE_PATH))
            digest,_ = roles.sources._hash(gate,deadline,1<<16)
            need(digest==roles._WORKER_PINS[str(roles.sources.GATE_PATH)][0],"different running gate")
            roles._executable(s,p,mount,[(gate,roles._GATE_ARGV)],deadline)
            syscall,maps = read("syscall",256),read("maps",65536)
            site,pc,_ = gate_reader._site(syscall,pid)
            gate_reader._mapping(maps,pc,os.fstat(gate),os.sysconf("SC_PAGE_SIZE"))
            need(site=="first" and read("syscall",256)==syscall and read("maps",65536)==maps,"different first gate stop")
            record["site"] = site
        else:
            code = gb._service_code(s,pid,p,mount,deadline)
            need(code==dict(roles.SERVICE_CODE)|{"unit_digest":profile.SERVICE_UNIT_DIGEST},"different stopped service code")
        gb.native.process.require_live_pidfd(fd)
        emit(verified_first_stop=record)
        return record


def cleanup(owned, boot):
    failures = []
    for u in UNITS:
        try:
            need(Path("/proc/sys/kernel/random/boot_id").read_text().strip()==boot,"guest boot changed")
            r = show(u)
            if not retired(r):
                need(u in owned, "unknown invocation; guest disposal required")
                fd = owned[u][1]
                poller = select.poll()
                poller.register(fd,select.POLLIN)
                if not poller.poll(0):
                    need(r["InvocationID"]==owned[u][2] and r["MainPID"]==str(owned[u][0]),
                         "replaced invocation; guest disposal required")
                    try:
                        signal.pidfd_send_signal(fd,signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                else:
                    need(r["InvocationID"] in ("",owned[u][2]) and r["MainPID"] in ("0",str(owned[u][0])),
                         "another invocation after original termination; guest disposal required")
                need(poller.poll(2500),"no terminal event from original pidfd")
                end = time.monotonic()+3
                while not retired(r:=show(u)) and time.monotonic()<end:
                    need(r["InvocationID"] in ("",owned[u][2]),"replacement while retiring")
                    time.sleep(.03)
                need(retired(r),"unit still owns a process or cgroup")
            emit(retired=u,main_pid=0,cgroup_absent=True)
        except (ValueError,OSError,RuntimeError,subprocess.SubprocessError) as e:
            failures.append(u+": "+str(e))
    need(not failures,"; ".join(failures))


def run(pin):
    global gb,roles,gate_reader,profile
    need(os.geteuid()==os.getegid()==0 and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
         and sys.platform=="linux" and os.uname().machine=="aarch64","pinned isolated root guest manager required")
    os.umask(0o077)
    need(os.path.samefile("/proc/self/exe",PYTHON),"wrong manager interpreter")
    pinned(PYTHON,"sha256:7863a4d5e03fde7791c7f8c2c304cf3522f435e19745364ad18a6b7a0458af57",64<<20)
    isolated()
    safe_parents(SRC)
    need(os.statvfs(SRC).f_flag&os.ST_RDONLY,"writable source staging")
    sys.path.insert(0,str(SRC))
    from aragorn import pi_core_task_owner_roles as roles, pi_core_task_gate_stop_reader as gate_reader
    from aragorn import pi_core_task_guest_binding as gb, pi_core_task_group_launch_profile as profile
    from aragorn import pi_core_task_readonly_owner as owner, pi_core_task_guest_channels as channels
    from aragorn.pi_core_task_static_capture import capture_static_entry, REFUSAL_LIMIT
    from aragorn.pi_core_task_installed_inventory import _source_plan, PAYLOAD_SHA256
    from aragorn.pi_core_coordinator_entry import _Inputs
    from aragorn.cas import CAS
    from aragorn.oci_worker_protocol import canonical_json
    from aragorn.pi_core_task_trace_store import _DOCS, _PARTS, _replay, _replay_self_capget
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    unit_pins = {WS:profile.WORKER_UNIT_DIGEST,SS:profile.SERVICE_UNIT_DIGEST}
    for unit,p in unit_pins.items():
        pinned(UNIT_DIR/unit,p,16384)
        r = show(unit)
        need(retired(r) and r["ActiveState"]=="inactive" and r["LoadState"]=="loaded" and
             r["Id"]==unit and r["FragmentPath"]==str(UNIT_DIR/unit) and not r["DropInPaths"] and
             r["NeedDaemonReload"]=="no","preexisting or substituted fixed unit")
    need(command("/usr/bin/systemctl","show","--value","-p","BindLogSockets",WS).strip()==b"no","log sockets not disabled")
    for path,_,p in profile.HELPERS:
        pinned(Path(path),p,65536)
    runtime = Path("/var/lib/aragorn/pi-task-runtime")
    root = Path("/var/lib/aragorn/pi-os")
    for p,(digest,limit) in roles._WORKER_PINS.items():
        if p!=roles.WORKER_UNIT:
            pinned(runtime/Path(p).relative_to("/opt/aragorn/pi-runtime"),digest,limit)
    pinned(Path(gb._WRAPPER),roles.SERVICE_CODE["wrapper_digest"],1<<20)
    raw = pinned(PAYLOAD,"sha256:"+PAYLOAD_SHA256,1<<20,readonly=False)
    plan = _source_plan(raw)
    safe_parents(OUT.parent)
    with ExitStack() as stack:
        inputs = _Inputs(time.monotonic()+26)
        stack.callback(inputs.close)
        grant = owner.read_grant(inputs,pin)
        need(grant["boot_id"]==boot,"different nominated boot")
        capget = grant["schema"]==owner.SELF_CAPGET_GRANT
        if capget:
            from aragorn.pi_core_task_capget_profile import FILES
            for rel,digest in FILES.items():
                path = (SRC.parent/"diagnostic"/"observe-fixed-task.py" if rel=="scripts/observe_pi_core_fixed_task_lima.py"
                        else SRC/Path(rel).relative_to("src"))
                pinned(path,digest,1<<20)
        OUT.mkdir(mode=0o700)
        save("start-claim.json",canonical_json({"release_digest":pin,"boot_id":boot,"observation_id":grant["observation_id"]}))
        def save_refusal(data):
            # Diagnostic evidence only. Never place this document in the success replay manifest.
            name = "capture-refusal.json"
            need(type(data) is bytes and 0<len(data)<=REFUSAL_LIMIT,"unbounded refusal sidecar")
            save(name,data)
            with os.fdopen(os.open(OUT/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
                st = os.fstat(f.fileno())
                need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600 and
                     st.st_uid==st.st_gid==0 and st.st_nlink==1 and st.st_size==len(data) and
                     f.read(len(data)+1)==data,"refusal sidecar private readback failed")
            emit(refusal_sidecar=name,bytes=len(data),digest="sha256:"+sha256(data).hexdigest())
        casdir = OUT/"cas"
        casdir.mkdir(mode=0o700)
        cas = CAS(casdir)
        for field in ("sources","loader_files"):
            for row in plan[field]:
                path = (runtime/Path(row["path"]).relative_to("/opt/aragorn/pi-runtime") if field=="sources"
                        else root/row["path"].lstrip("/"))
                data = pinned(path,row["digest"],128<<20)
                cas.put_expected(BytesIO(data),expected_digest=row["digest"],max_bytes=len(data))
        def bound():
            inputs.guard()
            need(Path("/proc/sys/kernel/random/boot_id").read_text().strip()==boot,"changed boot")
            return True
        errors,owned = [],{}
        with channels.hold_task_namespace(deadline=inputs.deadline,guard=bound) as publish:
            def check_namespace_cleanup():
                need(all(not os.path.lexists("/run/"+p) for p in (channels.OWNER,channels.VIEW)),
                     "socket namespace cleanup uncertain")
                emit(namespace_removed=True)
            # Runs after the namespace context unwinds, even on a refused capture.
            stack.callback(check_namespace_cleanup)
            try:
                isolated()
                try:
                    command("/usr/bin/systemctl","start","--job-mode=fail",*UNITS,timeout=6)
                except (ValueError,subprocess.TimeoutExpired) as exc:
                    errors.append("single start: "+str(exc))
                for unit in UNITS:
                    try:
                        owned[unit] = capture_pidfd(unit,stack)
                    except (ValueError,OSError,RuntimeError,subprocess.SubprocessError) as exc:
                        errors.append(unit+": "+str(exc))
                for unit,identity in owned.items():
                    try:
                        first(unit,identity,min(inputs.deadline,time.monotonic()+3))
                    except (ValueError,OSError,RuntimeError,subprocess.SubprocessError) as exc:
                        errors.append(unit+": "+str(exc))
                need(not errors,"; ".join(errors))
                with owner.hold_readonly_owner(inputs=inputs,release_pin=pin,publish=publish) as held:
                    result = capture_static_entry(held,payload_raw=raw,retain_refusal=save_refusal)
            finally:
                cleanup(owned,boot)
    isolated()
    # Replay after retiring the two roles. Archive the raw inputs even if their independent verification refuses.
    records,kwargs = result["records"],dict(result["replay_inputs"])
    if capget:
        need(kwargs["expected_challenge"]["nonce"]==owner.capget_nonce(grant),"different nominated health challenge")
    need(set(records)==set(_PARTS),"incomplete raw sidecars")
    def put(data):
        need(type(data) is bytes and 0<len(data)<=4<<20,"unbounded trace original")
        return cas.put(BytesIO(data),max_bytes=4<<20)
    pins = {k+"_digest":put(data) for k,data in records.items()}
    pins["expected_observation_digest"] = put(result["observation_raw"])
    for key,field in _DOCS.items():
        need(put(kwargs.pop(key))==kwargs["expected_bindings"][field],"different evidence manifest")
    save("replay.json",canonical_json(dict(pins=pins,expected=kwargs)))
    proof = (_replay_self_capget if capget else _replay)(CAS(casdir,read_only=True),pins,kwargs)
    emit(replay=proof,challenge=kwargs["expected_challenge"],worker=kwargs["expected_worker"],clock=kwargs["expected_clock"])


if __name__=="__main__":
    def timed_out(*_):
        raise TimeoutError("external deadline; cleaning owned generation")
    signal.signal(signal.SIGTERM,timed_out)
    try:
        need(len(sys.argv)==2 and re.fullmatch(r"sha256:[0-9a-f]{64}",sys.argv[1]),"single protected release pin required")
        run(sys.argv[1])
    except Exception as exc:
        emit(refused=type(exc).__name__,reason=str(exc)[:512],
             **({"diagnostics":[n[:256] for n in exc.__notes__[:2]]} if getattr(exc,"__notes__",None) else {}))
        raise SystemExit(1)
