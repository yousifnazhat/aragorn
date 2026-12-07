# D3: linked no-ring Node ran; file-read guard refused

**Result: REFUSED_INCOMPLETE, not a worker-read or health pass.** The standalone
no-ring object is no longer the limit: the [complete executable was built and
inspected offline](fixed-worker-linked-node-build.md#full-executable-offline-finding).
The unchanged policy did not let this worker complete the observation.

## Exact release and run

- Signed inspection source: `03951df67e0927ea3e75d40d3d74c806363027fb`.
  Signed managed worker/replay release: `ae6b39fdf763f6b99d660f2cb578ac5425558729`,
  integrated as `c872709e6af51d16f0d3f9fec033052fe6fbf2bc`.
- Both signed nominations select the unstripped 125,142,728-byte ELF
  `103b2ff6c36375e695d641831bc06873b456b39eb6f55a12db5a531af59765e9`.
  The new payload digest is
  `b633c6418ba6b8f23c98fdbf7c29c43c85d2ec3ca7c39e303b4df9fb21550363`;
  reversing just the Node row reconstructs the previous manifest. Both pin
  the private build receipt `78721b7ee6203cf5556024ccdda1876dcf99c29f54817abacaf4fdf7e63ca8df`.
  This is a separate, explicitly selected profile, not a change to historical replay.
- One disposable direct-Lima ARM64 boot using the retained Ubuntu image,
  no host shares or default routes in the observation, systemd 259.5 and
  effective `BindLogSockets=no` before either unit started.
- The owner observed both original stops. Independent Mac replay after
  retirement verified the revised Node exec on the original worker (PID 2317,
  start ticks 14621), and one completed self-only empty-capability query.
  Empty capabilities are **not** a fresh health answer.

## What blocked the full read

At trace sequence 1657 the original worker entered `openat`, which returned
FD 17. A stack-limit query and `newfstatat` followed. At sequence 1669 it
entered ARM64 syscall 63, `read(17, ..., 1024)`. The observer refused
`NODE_FILE_NOT_PROTECTED_READONLY_VIEW`. There is no completed read of that
FD in the retained record, no independent contiguous entrypoint coverage,
and no subsequent verified fresh challenge.

The refusal happened on the regular-file path. Its record contains neither
the file's kernel identity nor which of ownership, link count, mode, size and
read-only mount checks failed. A raw pathname pointer is not an observed path.

**Corroboration, not proof:** the exact retained libc
(`e4ac8ae1d81e4865e3aadedb962879cf9415903b3f2ba81ec75e9962b86ab8b0`)
has a single `/proc/self/maps` literal at ELF offset `0x156618`.
`pthread_getattr_np` passes it to `fopen64` and immediately queries
`RLIMIT_STACK`; the subsequent fstat path uses an empty string at
`0x1590a0`. Both recorded pointer values independently fit those offsets at
the same 64 KiB-aligned base. This makes the worker's own memory map a
credible candidate, but does not bind that object to FD 17 or authorize it.

## Evidence and next decision

The guest and Mac computed the same raw archive SHA-256
`ff903c88d1fe125d6ac63c78ed4adb92d8b99fa53aa2e703f9c225de5e0d3c4d`.
The independent host review SHA-256 is
`8fee7d8a7304d1c5d988b351be7d10994b0a3dbb349b385d7ccac8434dccafeb`.
Both original units had zero main/control PIDs, no cgroup and zero restarts;
the private namespace and the exact Lima VM were removed. No task, model call,
quickstart, or D2/D5 acceptance attempt was performed.

Do not rerun this release unchanged or grant general procfs access. The next
useful capture would have a **different acceptance check**: preserve just the
rejected descriptor's metadata and failed predicate while the same generation
and duplicated FD are held. No contents, resume, file allowance or health
claim. Independent replay must reject substituted FD, stop and generation.
If the runtime needs a live kernel-provided startup input, avoiding that
dependency or admitting it under a separate versioned policy is a design
decision outside the approved ARM64 libuv patch.
