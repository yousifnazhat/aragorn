# D3 successor preparation: ARM64 libuv object, not a linked worker

Starting point: signed local main `4c9b0cc948677b0b532454f8f83c6adf5c7cb4c8`.
The unchanged pinned worker's [startup refusal](fixed-worker-node-no-ring-decision.md)
is the retained negative case. No boot or repeat of that check was necessary.

## Upstream or downstream?

The current upstream LTS versions reviewed on 2026-12-06 were
[22.23.5](https://github.com/nodejs/node/blob/60553651579ec33ca1aef9e1eedab2c3855f1f7e/deps/uv/src/unix/linux.c),
[24.23.0](https://github.com/nodejs/node/blob/77ab945455a12bfcef0b1dc6c4a0b1dc6c76cee5/deps/uv/src/unix/linux.c)
and [26.14.0](https://github.com/nodejs/node/blob/193c052e408b17c35a6c867858c16bcdfe89f5da/deps/uv/src/unix/linux.c).
Their Linux loop initializer requests a 256-entry control ring with flags zero.
On GNU/Linux AArch64 the decision returns true for that path before the optional
filesystem-ring setting is consulted. None of these stock releases solves
the refusal. This does not rule out future releases or establish anything
about an unreviewed distribution build.

The proposed [one-file patch](../../../packaging/pi-core/node-no-ring-v1/linux-arm64.patch)
keeps the existing Node 24.22.2 source and Pi interface. It selects the existing
epoll path by returning false at libuv's ring decision for Linux AArch64,
covering the control and filesystem rings. It introduces no runtime option.
It does not edit the observer, the syscall policy, Pi, the worker launch
arguments or the historical runtime pins. **This patch is downstream; it is
not part of an official Node distribution.**

## Provenance and offline result

- The untouched [source archive](https://nodejs.org/dist/v24.22.2/node-v24.22.2.tar.xz)
  has SHA-256 `8fe2ec1723bb9f8d0b683907c82708debbeda64af21cb2aa214c4241eed0a061`.
  Its entry was verified against the original, detached-signed checksum list
  (list SHA-256 `aec92ae945293821c22aed4c37b97741688254bac353b861fc9fb25b81ce4567`,
  already bound in the signed Aragorn design). Offline GPG verification used
  Node's active public keyring at release-keys commit
  `481637f813e912c4aa3622d7964ab426c97b8e8d`; signer fingerprint
  `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356` matches the Node releaser list.
  This authenticates the original archive, not the downstream modification.
- The [focused stage](../../../tests/test_pi_core_node_no_ring_source.py)
  checks the exact original and patched C file, compiler/disassembler digests
  and the complete preprocessed input before cross-compiling just this unit.
  The retained ELF64 AArch64 relocatable object is
  `7e8963f2d379cb1c3b3e10c1d534937f6805227c6dcefa98af4caad0aad9c60d`.
  The full initializer disassembly shows an epoll creation call, a success
  return or errno lookup on failure, and no syscall/indirect branch to ring setup.
  This is not a claim that the whole object lacks low-level syscall wrappers.
- One focused check passed, fingerprint
  `b057a55a1b7ab723cc12fa821c42a73afe8e3213f2b1b273e24d00f9ee65928f`.
  The first catalog selection was refused before executing checks: the legacy
  registry was already full. Its bytes and capacity are unchanged. The
  existing task-owner catalog owns the new stage. The original archive,
  detached signature, object, disassembly and pipeline result were retained
  locally. No worker, VM, provider or broad suite ran.

For a new host with the pinned tools, supply the authenticated release's
`deps/uv` and the B40 ARM64 sysroot as `.aragorn/node-no-ring-v1/uv` and
`.aragorn/node-no-ring-v1/sysroot`. The command is
`python3 -B -m scripts.phase3_task_owner_pipeline run pi-core-linux-arm64-no-ring-object`.
Do not rerun on this host solely to reproduce the recorded finding.

## Release decision before Lima

The missing artifact is **the full, linked, independently inspected ARM64
Node executable**. The B40 sysroot is for systemd C clients, not an approved
Node C++ build toolchain. Do not pass the object hash as an executable pin.
If downstream maintenance is accepted, pin the full offline builder,
rebuild against reviewed Node security updates, inspect the linked executable,
loader and library closure, and bind its actual digest independently in the
successor launcher and replay verifier. Keep the original executable and
historic replay intact. If only stock upstream is acceptable, retain the
hold until a compatible supported build is available.

Only after that executable gate passes may the owned Lima observation proceed:
same generation, every byte of the pinned entrypoint, then the separate
100 ms health challenge, independent replay and verified cleanup. None of
those live results is established by this object; D2 and D5 remain held.
