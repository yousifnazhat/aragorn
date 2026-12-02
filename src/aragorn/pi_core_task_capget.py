"""Read one ABI-v3 capability query from the fixed Node leader, not an arbitrary PID."""
import os
import re
import struct

from . import pi_core_node_source_observer as node, pi_core_task_owner_roles as roles
from .pi_core_state_admission import _need


SCHEMA = "aragorn/static-task-node-source-observation/v3"
_STATUS = frozenset(b"Tgid Pid TracerPid Uid Gid Groups NoNewPrivs CapInh CapPrm CapEff CapBnd CapAmb".split())


def self_header(raw, leader):
    _need(len(raw)==8, "bad capget header length")
    version,pid=struct.unpack("<Ii",raw)
    _need(version==0x20080522 and pid in (0,leader),"capget requires V3 and the original leader itself")


def stack_mapping(raw, h, d):
    _need(all(type(p) is int and 0<p<2**63 and p%8==0 for p in (h,d)) and
          (h+8<=d or d+24<=h),"capget buffers invalid or overlapping")
    lines=[line for line in raw.splitlines() if line.endswith(b" [stack]")]
    _need(len(lines)==1 and len(lines[0])<=256,"ambiguous capget stack")
    m=re.fullmatch(rb"([0-9a-f]+)-([0-9a-f]+) rw-p 0+ 00:00 0 +\[stack\]",lines[0])
    _need(m and int(m[1],16)<=min(h,d) and max(h+8,d+24)<=int(m[2],16),"capget buffers outside private leader stack")
    return lines[0].decode("ascii")


def _frame(session,event,deadline):
    # Syscall addresses come only from the original wait, never a caller or the worker protocol.
    owned=session.owned
    h,d=event["args"][:2]
    def read(name,maximum):
        return roles.kernel._read(owned._proc,name,maximum,owned._mount,deadline)
    status=read("status",65536)
    ticks,_,state,threads,cred=roles.kernel._parse_subject(read("stat",8192),status,owned.pid)
    roles.kernel._limited(cred)
    _need(state==("t","t") and threads==1 and ticks==owned.worker["start_ticks"] and
          (cred["uid"],cred["gid"])==(owned.worker["uid"],owned.worker["gid"]) and
          re.findall(rb"^TracerPid:[ \t]*([0-9]+)$",status,re.M)==[str(os.getpid()).encode()] and
          session.observer._thread==os.getpid(),"capget leader, tracer or credentials changed")
    fields=b"".join(line for line in status.splitlines(keepends=True) if line.partition(b":")[0] in _STATUS)
    _need(len(fields.splitlines())==len(_STATUS) and len(fields)<=1024,"malformed capget kernel evidence")
    stack=stack_mapping(read("maps",1<<20),h,d)
    header=node._NodeSession._peek(session,owned.pid,h,8)
    self_header(header,owned.pid)
    return {"header_hex":header.hex(),"status_hex":fields.hex(),"stack_map":stack}


def capture(session,event,deadline):
    from .pi_core_task_static_capture import _CaptureSession
    from .pi_core_task_readonly_owner import _ReadOnlyOwner
    _need(type(session) is _CaptureSession,"original fixed capture session required")
    _need(not session._in_challenge,"capget cannot advance health challenge")
    held=session._held
    _need(type(held) is _ReadOnlyOwner and held.capget_profile_digest and held._lifetime._session is session and
          held._lifetime._observer is session.observer and held._lifetime._subject is session.owned,
          "versioned held worker capture required")
    held._custody()
    w=session.owned
    pid=w.pid
    task=session.tasks.get(pid,{})
    _need(session.observer._executed and event["pid"]==pid and set(session.tasks)=={pid} and
          task["joined"] and task["stopped"] and task["call"] is None and
          task["start_ticks"]==w.worker["start_ticks"]==event["start_ticks"] and task["stop_seq"]==event["seq"] and
          session.observer._events[event["seq"]-1] is event and event["kind"]=="STOP" and event["event"]==0
          and event["status"]==0x857f and event["op"]=="ENTRY" and event["syscall"]==90,
          "capget requires the original stopped Node leader's syscall entry")
    task["entry_seen"]=True
    call=task["call"]=dict(nr=90,args=event["args"],seq=event["seq"])
    session._barrier(deadline)
    before=_frame(session,event,deadline)
    session._event("CAPGET_ENTER",pid=pid,call_id=event["seq"],epoch=session.epoch,**before)
    result=session._exclusive_exit(pid,call,deadline)
    _need(result["result"]==0 and result["is_error"] is False and task["stop_seq"]==result["seq"],
          "capget failed or returned uncertain data")
    after=_frame(session,event,deadline)
    _need(before==after,"capget kernel state, target or stack changed")
    data=node._NodeSession._peek(session,pid,event["args"][1],24)
    _need(data==bytes(24),"capget returned nonempty capabilities")
    held._custody()
    session._event("CAPGET_EXIT",pid=pid,call_id=event["seq"],epoch=session.epoch,
                   exit_seq=result["seq"],data_hex=data.hex(),**after)
