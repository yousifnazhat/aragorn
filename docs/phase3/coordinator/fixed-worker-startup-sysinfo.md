# D3: one startup memory query, original Lima worker

Signed source `bc5f5428cf85317176cfd6304cc2fc6cb5be9992` from
`0258aa208a668ed75d398b0cf5cc00155d3eb9e2`; signed merge
`4fbda70399d03363574631b195f6e4d89b369984`. The v8 capture and independent
reader are opt-in over the exact v7 projection and linked ARM64 release
`ae6b39fdf763f6b99d660f2cb578ac5425558729`. No change to Node, Pi,
the static gate, task service, general syscall list, deadlines,
ring prohibition, previous reader pins or qualification gates.

## Boundary

The one approved guest-wide `sysinfo` call (ARM64 179) is confined
to the original held leader after the verified memory-limit pair,
before source delivery and before any health challenge. Its history
must include the close of `memory.high`, the two resource queries,
and the read-only open returning -2. The pinned image's stack offsets
and relative literal addresses bind this sequence; relative addresses
alone do not attest path contents. A repeated or late call is forbidden.

Under the exclusive stop, verify that the complete 112-byte ABI buffer
is in the original private stack and the leader generation is unchanged.
The syscall gives the worker the guest's sysinfo structure. The observer
retains only memory totals and unit, not guest loads, process counts
or uptime. Require success, byte units and a matching total from the
protected observer's page count and page size before and after the call.
This is not the cgroup memory ceiling. The independent reader checks
the recorded joins, distinct accounting and order; this query supplies
no evidence of entrypoint delivery or a fresh challenge.

## Focused checks

The new case reproduced `NODE_UNSUPPORTED_SYSCALL` on v7. Corrections
to the inert capture fixture supplied the prior setup and limit-call
records required for refusal retention. Only the affected capture
stage reran. Final task-owner pipeline results:

- 21 capture checks: `f6cd73be90bbd1ebd923d24c35cca63ecd5bf372c777eff1236a1b6f8a1a2c08`.
- 10 independent replay checks: `877678370a4890129f634bb696fa4fd771e7dfb9bfd886fd3469c0bd78764b1b`.
- 2 projection and pin checks: `4821dff5765a3ad08b403e5a98d798ada14390245c17001925b3f9c31c380df8`.

## Single direct-Lima observation

The fresh, isolated ARM64 guest staged the signed package before either
role started (systemd 259, `BindLogSockets=no`). Observation only; no
workload, provider, pilot, benchmark or qualification. The host verified
the original exec, empty capabilities and retirement after teardown.

For PID 2315, start ticks 14809, the last verified `memory.high`
exit was event 1860. The recorded close, resource queries and failed
open led to exactly one observed `sysinfo` interval, 1893–1904.
Result 0, `totalram=3030171648`, `mem_unit=1`; the protected observer
independently reported 3,030,171,648 bytes. Host replay joined both
barriers, the original generation, the signed reader and the recorded
memory sample. Twenty in-memory substitutions were rejected across
preamble, generation, pointer, limit link, barriers, result and values.
This is replay of retained intervals, **not** a complete startup trace.

**REFUSED_INCOMPLETE.** Event 2197 stopped the same leader on ARM64
`readlinkat` (78), `AT_FDCWD`, buffer size 8191. There was no result
or subsequent resume. The pathname pointer was 1,576 bytes above the
one used for the verified membership open at event 1763. This is
consistent with the pinned Node v24.22.2 `src/env.cc` GetExecPath and
`deps/uv/src/unix/procfs-exepath.c` lookup of `/proc/self/exe`.
The trace does **not** prove the pathname or the target. No link query
was authorized or retried.

Both original units retired with zero main/control PIDs, no restarts
and no residual cgroups. The private namespace and owned VM were
removed; the final Lima list was empty. Private SHA-256 pins:

- Manager: `2697f41caf65d88a3f100035e3f037c7663e36faac5d7fd320771456f65829d3`.
- Archive (matching guest and host): `6a1554536429078b887966599b9251a7319a22e8d01424a05503c2111fff1363`.
- Refusal: `357a3e7a88918ef104e082cc35a47e3e19f7cef6aec27e3f5bd30a006b0c71df`.
- Host review: `d0440b9ba796a36df8dad56b5494f85716512943ff45a138c4ba24a8f29855c2`.
- Excerpt review: `0a585015072bc723d84dee55cf5d2858e39cfc5970eacd57ac1592781ef1b5d9`.

## Remaining gates

1. D2: useful pilot, denials, recovery and timing remain separate.
2. D3: no verified full entrypoint read or fresh challenge. Before
   another live attempt, inventory remaining startup calls from the
   pinned runtime together. Distinguish observed refusals from predictions.
   Any link exception needs a separate decision, an exact pre-resume
   path and worker check, and independent verification of the returned
   target. Do not enable generic link reads. The broader admission,
   RUN and workload gates are not closed by this observation.
3. D4: complete independent verifier inventory, then freeze.
4. D5: separate authorization for fresh acceptance and measurement.
