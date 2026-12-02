"""Independent decoder of the fixed ARM64 self-query evidence; no kernel access."""
import re

from .pi_core_source_observation_verify import _require


def _hex(value, size):
    _require(type(value) is str and len(value)==2*size and re.fullmatch("[0-9a-f]+",value),
             "STATIC_CAPGET_HEX")
    return bytes.fromhex(value)


def verify_sample(event, args, worker, tracer):
    header = _hex(event["header_hex"],8)
    _require(int.from_bytes(header[:4],"little")==0x20080522 and
             int.from_bytes(header[4:],"little",signed=True) in (0,worker["pid"]), "STATIC_CAPGET_NOT_SELF_V3")
    line = event["stack_map"]
    _require(type(line) is str and 0<len(line)<256, "STATIC_CAPGET_STACK")
    match = re.fullmatch(r"([a-f0-9]{1,16})-([a-f0-9]{1,16}) rw-p 0{8,16} 00:00 0 +\[stack\]",line)
    _require(match is not None, "STATIC_CAPGET_PRIVATE_STACK")
    lo,hi = (int(s,16) for s in match.groups())
    h,d = args[:2]
    _require(0<lo<hi<=1<<63 and lo<=h and h+8<=hi and lo<=d and d+24<=hi and h%8==d%8==0 and
             (h+8<=d or d+24<=h), "STATIC_CAPGET_ABI_RANGE")
    status = event["status_hex"]
    _require(type(status) is str and 0<len(status)<=2048 and len(status)%2==0,"STATIC_CAPGET_STATUS")
    raw = _hex(status,len(status)//2)
    _require(raw.endswith(b"\n"),"STATIC_CAPGET_STATUS")
    expected = {b"Tgid":[str(worker["pid"]).encode()],b"Pid":[str(worker["pid"]).encode()],
                b"TracerPid":[str(tracer).encode()],b"Uid":[str(worker["uid"]).encode()]*4,
                b"Gid":[str(worker["gid"]).encode()]*4,b"Groups":[],b"NoNewPrivs":[b"1"],
                **{k:[b"0"*16] for k in (b"CapInh",b"CapPrm",b"CapEff",b"CapBnd",b"CapAmb")}}
    for row in raw[:-1].split(b"\n"):
        name,sep,body = row.partition(b":")
        _require(name in expected and sep==b":" and re.fullmatch(rb"[\t ][\t 0-9]*",body) and
                 body.split()==expected.pop(name), "STATIC_CAPGET_KERNEL_CREDENTIALS")
    _require(not expected,"STATIC_CAPGET_INCOMPLETE_CREDENTIALS")


def verify_result(event, original, stop):
    _require(type(event["exit_seq"]) is int and event["exit_seq"]==stop["seq"] and
             stop["result"]==0 and stop["is_error"] is False and
             all(original[k]==event[k] for k in ("stack_map","header_hex","status_hex")) and
             _hex(event["data_hex"],24)==bytes(24), "STATIC_CAPGET_CHANGED_OR_NONEMPTY_RESULT")
