# D3: fixed worker self-maps startup

Base `db980487df5868d273b5ec6ff3bfa8474ec77691`; signed policy source
`4d4cb5f398f70a67722b3ed152435a4bd2fbd7c7`, merged as
`38a2381c320b743c4399baf7e7ba64907b52ece8`. The host selects the signed source
before staging, over the existing linked release
`ae6b39fdf763f6b99d660f2cb578ac5425558729`. No worker or service rebuild.
The nominated worker executable, entrypoint, gate, launch, capget,
no-ring build and ordinary file checks are unchanged.

## Scope of the change

Only the fixed worker observation projection opts into the self-maps v1
policy (observation v4). The ordinary frozen reader still refuses this
file. The new reader requires exactly the prior ownership and read-only
mount refusal, after the self-capability query, before source reads or a
challenge. The leader's read-only open, stack-limit query, file check and
1,024-byte read are joined to an all-stop barrier and original role.
No descriptor number or path string grants access. Held duplicate and
confirmation must match the numeric worker's maps object under its pinned
procfs view, including mount, inode, type and ownership, before and after
the read. Repeated reads must advance on the same description; a new
stream cannot substitute the object. Limits: four opens and 128 reads
total, within existing trace and time budgets. No maps contents recorded.

Maps events have separate counters. Only pinned source intervals prove
delivery; the fresh challenge must follow them. The independent reader
checks the original trace, not a summary supplied by the worker.
A refusal excerpt remains a refusal.

## Affected checks only

The first capture test reproduced the previous rejection. A second-open
test showed that replacing the held, duplicate and witness inodes together
could fool a per-stream comparison. Capture and replay now require identity
continuity across opens. The original failures are retained. Final
task-owner pipeline results (fingerprint, not qualification evidence):

- `pi-core-task-self-maps`: 14 passed, `sha256:93d5eff79a8a3f560a96b58f8641b2ffd7404f65bd7d40af807ec4d2bf173fd9`.
- `pi-core-task-self-maps-replay`: 8 passed, `sha256:24364394b87c10f3f3a990f47093557a0d11698df2cc651e32df11c489b8c557`.
- `pi-core-task-self-maps-profile`: 2 passed, `sha256:279cfff9dbcfa6ba80477454b2a03c0ddebd1fbf4bdca4081853723d65b483e2`.

## One direct Lima observation (refused, retained, retired)

The local ARM64 guest used the pinned Ubuntu image, systemd 259 and
`BindLogSockets=no`. The fixture checked ownership, absence of host
shares and removal of IPv4/IPv6 default routes. It verified the exact
manager archive before release. There was one observation and no task,
provider, cloud allocation or automatic retry.

Host review after deletion joined the claim, original gate, Node exec
and one self-capget pair to the worker (PID 2312, start ticks 14994).
The private refusal retained **excerpts**, not an entire trace:

- Events 1669–1680: FD 17, offset 0, result 1,024.
- Events 1723–1734: same FD and object, offset 3,072, result 777.
- Event 1745: `NODE_UNSUPPORTED_SYSCALL` on ARM64 syscall 123,
  `sched_getaffinity(2312, 32, …)`, at entry. Target equals the worker
  PID. No result, CPU mask, calling library or later progress is established.
  The capture and independent replay allowlists still exclude both
  123 and the separate setter 122. Ring creation remains forbidden.

The host checked the two retained read intervals, including both
all-stop barriers and the raw leader exits, using the signed replay
reader. Six in-memory changes were rejected: generation, FD, confirmed
inode, worker-relative inode, result and offset. The absent middle
intervals are **not** inferred. Maps progress is neither an entrypoint
read nor a health response. Both roles retired with zero main/control
PIDs, no cgroups or restarts; the private namespace and owned VM were
removed. Guest and host archive digests matched.

Private evidence SHA-256 (raw data is not published):

- Manager archive: `dbe9f751d33e48bf28bd63848c7347cb93a1b22adf37cf87a706365d39250d1a`.
- Original archive: `c733aeb4ecc8712dfee57bab8881a6e588aa755616c457c4572c29e29dc59e45`.
- Refusal: `cf2a0966f4e07d158dd081839bef4b58de689dd520da8254523b01f6bdced006`.
- Retired host review: `62e953b64653abb5330c7ec654afd68611eac21c81dcf583f612ecddb0c5f356`.
- Excerpt review: `be48c71055ceb171399d7dfd5ed5edbcc0f1e755cb5a88f7eaf685709eacc97e`.

## Remaining

1. D2: useful pilot remains separately gated. No B49 change.
2. D3: decide whether to permit a versioned, bounded leader-self CPU
   affinity **query** at startup. Reject other targets, changed generations,
   invalid lengths and inconsistent evidence. Do not grant setters or make
   123 ordinary. Only after an approved change, require the original
   worker's full pinned entrypoint intervals before a fresh challenge and
   independent post-retirement replay. This observation proved neither.
3. D4: verifier coverage and freeze remain open.
4. D5: separate fresh acceptance and measurement authorization still required.
