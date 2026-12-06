# D3 runtime decision: the pinned Node probes io_uring during startup

**No-go for another direct-Lima attempt on the unchanged runtime and guard.**
The Linux ARM64 worker can tolerate a ring setup error *after* a syscall
returns. Aragorn's current guard refuses the attempt *before* it executes.
The filesystem switch `UV_USE_IO_URING=0` does not suppress this startup
probe. No supported launch setting was found that can deliver the requested
same-worker proof with this executable.

## What ties the finding to the worker

- Baseline: signed local main `2564343f1c3c5fbfba3946efe470cc7329deb0e6`.
  The [distribution pin](../../../packaging/pi-core/linux-build-toolchain-v1.json)
  selects Node v24.22.2; the [worker role](../../../src/aragorn/pi_core_task_owner_roles.py)
  pins the executable independently. The retained task-root ELF's SHA-256 is
  `b4855de8c4781130b722ceaec9718fed77cca3eed2e5cfc5455e267c0b9ee3b0`;
  its GNU build ID is `7e898889d80d9f3697800b4b10b558d034b30dcf`.
  Its compiled `uv_version()` returns `0x013401` (libuv 1.52.1).
- The [original refusal](fixed-worker-lima-self-capget.md) recorded this ELF
  digest at exec (sequence 11). The sidecar's final row on the original worker
  (PID 2297, start ticks 23480) is sequence 1187, syscall-entry 425, first
  argument 256, result null. This is consistent with the startup path below;
  it is not a recorded syscall exit, a ring FD or a recorded instruction pointer.

## What the retained ELF does

These are ARM64 virtual addresses in that exact ELF, read offline with
`llvm-objdump`. No guest run or reconstruction from generic upstream source
was used.

| Site | Finding |
|---|---|
| `uv_loop_init`, `0x18eda98` | Calls `uv__platform_loop_init`. |
| `0x18f9920` through `0x18f998c` | After successful epoll creation, both the cached and queried kernel-version paths reach syscall 425 with 256 entries. Kernel version selects setup flags, not whether to attempt setup. There is no configuration lookup on that path. |
| `0x18f9994`–`0x18f9998`, `0x18f9afc`–`0x18f9b0c` | A returned -1 causes platform loop initialization to return success with epoll. This branch is unreachable from a terminal refusal at syscall entry. |
| Separate `uv__iou_init` branch, `0x18f93fc`–`0x18f943c` | The getenv site references `UV_USE_IO_URING` (literal at `0x377fd48`). This controls the optional filesystem/SQPOLL path; it does not guard the preceding platform loop initializer. |

There is a separate delivery constraint: the [fixed task gate builder](../../../scripts/build_pi_core_task_worker.py)
retains the [static gate's](../../../packaging/pi-core/source-gate-view-v3.c)
explicit Node argument vector and HOME/PATH-only environment. An exported host
or systemd variable would not reach the worker. Changing environment delivery
alone would still leave the startup probe.

## Decision and next acceptance

Recommend reviewing a versioned Linux ARM64 Node/libuv successor with the
same Pi interface whose event loop does not issue a startup ring probe.
Prefer a supported upstream configuration or release if authenticated
source and the exact built ELF establish that behavior. No candidate is
approved or claimed compatible here. A custom build that would need ongoing
maintenance is a separate choice. Do not silently replace the reviewed pin,
allow syscall 425, synthesize a syscall result or change the observation guard.

First compare the proposed build and provenance offline. Only after review
and pinning, use a single isolated direct-Lima observation for the changed
candidate. Independent replay must show the same generation read every byte
of the immutable pinned entrypoint, followed by a distinct timely (100 ms)
health challenge, with retained originals and verified cleanup. Empty
capabilities do not prove health. Neither that read nor that challenge is
proved today. No D2 pilot, broader D3 coverage, freeze or D5 qualification
follows from this offline finding.
