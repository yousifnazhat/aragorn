# D3: fixed-worker startup CPU affinity

Signed policy `eed28f415e0b99e1ed78c832976941a7f64f80d2` on
`78a46a77bfa1d85cd9183c26f435d239b433689e`; signed merge
`ea488085a72aa06462b488ce956027e0a9cc3b0a`. The host explicitly selects
a verified Git revision over the same linked ARM64 release
`ae6b39fdf763f6b99d660f2cb578ac5425558729`. No change to the
worker, gate, service, Pi, ordinary syscall lists or retained readers.

## Versioned policy

The v5 capture and independent reader allow only a held, post-exec
leader to query its own allowed CPUs before source delivery. The first
explicit 32-byte query must follow the successful close of the leader's
observed maps stream. Another explicit query requires a new stream.
The self alias (0) with the 128-byte ABI buffer is only available
after success. The observer never generates a syscall or retries one.
It can record libc increasing a rejected size only after kernel EINVAL,
for the same target and exactly double the size. Limits: 1,024 bytes,
eight queries, no unfinished sizing sequence. No setter or ring setup.

The query runs between all-thread stops. The tracer joins PID, start
ticks, original handles, unit and clock; compares the private writable
buffer mapping and CPU allowance before and after; and checks only the
returned words against the kernel's allowed mask. Unwritten bytes are
never inspected. Query counts do not count as file delivery or challenge
progress. The independent replay checks the stop sequence, bindings,
result, accounting and ordering against the signed policy.

## Focused verification

The initial capture test reproduced `NODE_UNSUPPORTED_SYSCALL` before
the policy was connected. The failed fingerprint is retained. Final
task-owner pipeline fingerprints (developer checks only):

- `pi-core-task-self-affinity`: 20 passed, `sha256:81199c55e61c1e0ac685b2bdc556d942a457025d76894b5ac72a8bb503ac9367`.
- `pi-core-task-self-affinity-replay`: 7 passed, `sha256:7cf5858430a068ff3595a1cf56a1989d68441a994d193ecb597194888404580a`.
- `pi-core-task-self-affinity-profile`: 2 passed, `sha256:2f6d7f13a68156080c05ec820bbfb7995f2e9c2dd82aa6236a9eaf69985ea7dd`.

## One fresh direct Lima observation

The pinned local ARM64 guest reported systemd 259 and
`BindLogSockets=no`. The host checked the guest identity, absence of
shared mounts, removal of default routes, installed pins, read-only
mounts and two inactive roles before the one-time observation. No
provider, task execution, workload or qualification was requested.

**Recorded progress.** Independent host review after retirement joined
the original claim, Node exec and empty-capability proof to the worker
(PID 2321, start ticks 15004). The refusal trace retains the first and
last maps intervals, the successful close of FD 17 and the affinity
query at events 1751–1762. The explicit target was the original leader,
size 32. The raw kernel result was 8 bytes, matching the leader's
`Cpus_allowed` mask of 0x3. Both all-stop barriers preserved the other
five threads' stops. Host replay of this interval using the signed
independent reader rejected eight in-memory substitutions: generation,
target, size, address, return length, mask, CPU allowance and barrier
stop. This is evidence of that interval only, not a full trace.

**New refusal.** A later read-only open returned FD 17 again. The same
leader stopped at event 1783 on `read(17, …, 1023)` with
`self-maps scope or startup window`. The maps contract requires a
1,024-byte request with the pinned stack-query sequence. The number
17 does not identify the file. The retained excerpt provides no result
or independent identity for this new descriptor. The pinned Node
v24.22.2 source (`src/api/environment.cc`, `SetIsolateCreateParamsForNode`;
`deps/uv/src/unix/linux.c`, `uv_get_constrained_memory`; Unix
`core.c`, `uv__slurp`) is consistent with a 1,023-byte
`/proc/self/cgroup` request. That is a hypothesis, not file evidence.
No guard was widened. No repeat boot.

Both roles retired, with zero main/control PIDs, no restarts or residual
cgroups. The private mount namespace and owned VM were removed.
The guest and host archive hashes matched. Private evidence SHA-256:

- Manager: `8e7c1dae1d547b63bff5ed763bb18c6143d09188cdeed4ad80169b45a5a795be`.
- Archive: `d71e8006a06dc70d2980e008107f01149608cd4ad04360b0e8756338354ffca4`.
- Refusal: `5b89eb05ae85261d5016d07976da9ac1b910d2cc2a97a7ffa252ab7895fb65e9`.
- Host review: `881d00eae4d20edaea6523d7cc35cf683a65ecc8fd528745737b8ef9d414e653`.
- Excerpt review: `3928c81159376ffe88a08e7266e5d4b4e0b32dccebf89e0974339f85615bf36c`.

## Remaining decisions and gates

1. D2: useful pilot remains separate and gated. B49 unchanged.
2. D3: a new startup file policy requires approval. First bind the held
   descriptor to an independently resolved numeric-worker cgroup file in
   the original mount view. Refuse mismatches without reading or resuming;
   retain the denied identity. Do not relax the maps rule. Still require
   full pinned entrypoint coverage and a fresh post-read challenge for the
   same generation; neither was proved here.
3. D4: verifier inventory and freeze remain open.
4. D5: no acceptance or measurements authorized.
