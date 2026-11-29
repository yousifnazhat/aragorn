"""Cross-build only the two fixed group-clearing launchers, never execute their target."""
from pathlib import Path
import stat
import time

from scripts import build_pi_core_source_gate as gate

SOURCE_PIN = "a6cacae618a8269fa56a75e9cb7833ac879f3e37a986b6a6b7b58b17e034fd01"
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/".aragorn/task-group-launch-v2"


def build():
    package = ROOT/"packaging/pi-core"
    raw = gate.regular_bytes(package/"task-group-launch-v2/clear-groups.c",16384)
    gate.require(gate.sha256(raw)==SOURCE_PIN,"credential launcher source differs")
    _,_,cc,ld = gate.load_toolchain(ROOT,package/"source-gate-toolchain-v3.json",gate.VIEW_TOOLCHAIN_PIN)
    OUT.parent.mkdir(mode=0o700,exist_ok=True)
    gate.require(OUT.parent.resolve(strict=True)==OUT.parent and
                 not stat.S_IMODE(OUT.parent.stat().st_mode)&0o022,"unprotected build parent")
    # Never adopt an incomplete build. The compiler and linker logs survive failures.
    OUT.mkdir(mode=0o700)
    output = {}
    deadline = time.monotonic()+30
    for role in ("worker","service"):
        scratch = OUT/role
        scratch.mkdir(mode=0o700)
        gate._write(scratch/"source-gate.c",b"#define "+role.upper().encode()+b"_ROLE 1\n"+raw)
        for phase,cmd in zip(("compile","link"),gate.commands(cc,ld,scratch),strict=True):
            gate._command(cmd,scratch,phase,deadline,deadline+5,[])
        binary = gate.regular_bytes(scratch/"source-gate",65536)
        gate.shared.require_static_arm64_elf(binary)
        name = role+"-credentials"
        gate._write(OUT/name,binary)
        (OUT/name).chmod(0o555)
        output[name] = {"bytes":len(binary),"sha256":gate.sha256(binary)}
    receipt = dict(schema="aragorn/fixed-task-credential-launch/v1",toolchain=gate.VIEW_TOOLCHAIN_PIN,
                   source_sha256=SOURCE_PIN,outputs=output,target_executed=False)
    gate._json(OUT/"receipt.json",receipt)
    return receipt


if __name__=="__main__":
    print(gate.canonical(build()).decode())
