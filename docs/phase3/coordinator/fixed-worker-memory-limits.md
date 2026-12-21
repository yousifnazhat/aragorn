# D3: startup memory limits for the original worker

Signed source `956f0d1f43c9cd266c1786a1e6e0cf049a476498` from
`3a03430dc314814a3556e3670123f7d69c75e7f8`; signed merge
`ad4a1f47ee12f1f3f173216e2401f4976488fcf4`. The host selected the
v7 observer and replay over the same linked Linux ARM64 Node release
`ae6b39fdf763f6b99d660f2cb578ac5425558729`. No change to the service,
worker, gate, Node build, Pi, ordinary syscall policy, timing bounds,
ring prohibition or earlier evidence readers.

## Read contract

Only the original, stopped leader can use the startup exception. Each
verified membership read must precede a pair: `memory.max`, then
`memory.high`, in the worker's own unit. A close and fresh read-only
open must precede each 31-byte request at the pinned libuv stack
locations. No parent, sibling, other controller or write is authorized.

For each read, compare two held copies of the same description with
a fixed, no-follow lookup from the worker's root. Require the original
unit and namespace, read-only cgroup2 mount and distinct stable objects.
Read a single bounded limit line using a separate open, then confirm
it again after the leader's exclusive read. Compare the returned bytes
with both observations. Only those returned bytes are retained, not
word padding from the observer. Reopened limits must be identical.
This checks the observed values, not enforcement of a memory ceiling.
Neither the limit pair nor its accounting substitutes for reading the
entrypoint or answering a later fresh challenge.

## Affected checks

The initial case reproduced `NODE_UNCLASSIFIED_REGULAR_READ`. A
negative fixture then counted its own pre-existing source event. The
corrected assertion checks only newly emitted events and no resume.
Only its capture stage reran. Final results:

- 24 capture checks: `a316bdcd64824fe80efe077f5e1713101867b0a2c4b18300b88e7dfdc87e0194`.
- 9 independent replay checks: `967e222c480b78144e3ea4ba9cd2d3e1575e9b18df2bab2429e2630977170327`.
- 2 projection and pin checks: `c5e6f264700973ba5ffb130ad9ae5df70a3ff02ff2107809e24a1429d2d15fd9`.

## One direct-Lima observation

A fresh isolated ARM64 guest (systemd 259, `BindLogSockets=no`) staged
the signed package with zero prior starts. Observation only; no task,
provider, benchmark or pilot. After teardown the host verified the
original claim, Node exec and empty-capabilities record. Independent
replay of the retained intervals joined the same leader (PID 2321,
start ticks 14499) to the 48-byte membership read at events 1773–1784
and two reads on read-only cgroup2 mount 667:

| Worker limit | Read entry to verified exit | Inode | Result |
| --- | --- | --- | --- |
| `memory.max` | 1809–1820 | 6836 | 11 bytes: `1073741824\n` |
| `memory.high` | 1845–1856 | 6835 | 4 bytes: `max\n` |

Both calls reused FD 17 after separate opens. The signed independent
reader checked the original membership, call history, file identities,
actual result and delivered bytes, with the host checking generation,
resumes and both all-stop barriers. It rejected 32 in-memory changes
(16 per interval) including substituted units, files, addresses,
lengths, membership links, return values, bytes and barrier witnesses.
These are selected intervals from a refusal, not a full observation.

**REFUSED_INCOMPLETE.** The same leader closed the second limit file,
queried two resource limits, then `openat` returned -2 at 1887. Event
1889 is a syscall-entry stop for ARM64 `sysinfo` (179), with no result
or further resume. The retained kernel headers identify the syscall.
Node v24.22.2 `src/api/environment.cc:211` calls `uv_get_total_memory`
even when a cgroup constraint is available. In the pinned libuv
`deps/uv/src/unix/linux.c:2077`, a failed `/proc/meminfo` lookup can
lead to this syscall. The prior open's pathname was not captured;
that explanation is consistent with the trace, not a path observation.
A guest-wide information query is outside this two-file policy.
No repeated boot or expanded syscall grant.

Both roles retired with zero main/control PIDs, no restarts and no
residual cgroups. The private mount namespace and owned VM were removed;
the final Lima list was empty. Private evidence SHA-256:

- Manager: `b9147c3a0520f66282c947e84190df08d88902a3a52d0e776cd7004a195fc03e`.
- Archive (matching host and guest): `fa66d89f46ee5e94d7a4eb0c75cc5bc168b0a621f1e075139eafc5f98cfc8bc5`.
- Refusal: `2802655b89b3ce2c70d4f97c5263b96c557f7c0a26d6ada5bf8f43900217ced8`.
- Host review: `130e2cb4fbc48df047e3d24b35dac95acfe0a422767ffef2dea22c9e6b72be29`.
- Excerpt review: `43b5613da2b7fa41999f9ea9b7a1242c135d27cd82ac05e104c8dff800b8cedd`.

## Remaining gates

1. D2: separately gated useful pilot; B49 unchanged.
2. D3: decide whether to allow a tightly bounded startup-only guest
   `sysinfo` query or keep it forbidden and change the managed runtime.
   Neither full pinned entrypoint delivery nor a fresh subsequent
   challenge was proved. Broader coverage remains open.
3. D4: verifier inventory and freeze remain open.
4. D5: no acceptance or measurement authorization.
