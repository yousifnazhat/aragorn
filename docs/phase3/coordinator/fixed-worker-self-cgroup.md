# D3: fixed-worker startup cgroup membership

Signed source `9f64d8c1c839518e9d9b0bce34f678af497df493` on
`bb58dee5c97f47cbf1a8a679b179649b3a9ce107`; signed merge
`a5aa491b7ba4c1eafcf69901e02790d6cca28cd1`. The observation uses the
same ARM64 release `ae6b39fdf763f6b99d660f2cb578ac5425558729`.
No change to Pi, Node, the static gate, task service, general syscall
policy, deadlines or prior evidence readers. Ring setup remains forbidden.

## What changed

The prior refusal at event 1783 lacked a file identity. A new occurrence
must prove its own identity **before** the leader can resume. Neither the
number 17 nor the 1,023-byte request grants a read.

The v6 profile requires a fresh read-only open after the maps and CPU
affinity observations, before entrypoint delivery or challenge. Under
all-thread stop, compare two copies of the held description to the
independently resolved numeric PID's `cgroup` in the worker's procfs,
distinct from its maps inode. Verify the cgroup namespace, unit membership,
zero offset and stack range. After the exclusive syscall recheck the
descriptor, generation, offset, mapping and membership. Only the exact
48 bytes `0::/system.slice/aragorn-pi-task-worker.service\n` count,
with a maximum of four fresh opens of that object. No controller file
is authorized. The independent reader binds both events to the raw
arguments, sequence and return. These bytes do not count toward source
delivery or fresh health.

## Offline evidence

The new case first reproduced the maps refusal. Final focused results:

- 18 capture checks: `db1fa10c220ec689e971d593faa8d8b1522c81c1a15a6800981913e62596ff23`.
- 8 replay checks: `d94b53e417a1cda85ce029be6da5b3a78007bb227e5d01ce8dc9d295f2c8e9ac`.
- 2 projection checks: `bee164b0020f546af4b724cd2dd0ec49b2f0b02d83dcc083869a1dcfe21ebdc0`.

One invocation omitted the stage selectors during development and ran
22 unintended offline stages. Twenty passed; the linked-artifact check
reported a different readelf library target and the ARM64 object check
lacked its local build directory. Their results remain in the cache.
Neither was retried or used as evidence for this policy.

## One guarded observation

On a fresh disposable direct-Lima ARM64 guest (systemd 259,
`BindLogSockets=no`), the grant covered observation only. No task,
provider, benchmark, pilot or acceptance. The independent host review
after teardown verified the original exec and empty-capabilities
observation, both roles retired, and VM deletion.

For PID 2313, start ticks 14398, the new open at 1767 returned FD 17.
Events 1781–1792 join the held read to the original worker's numeric
procfs object (mount 623, inode 22169). A request for 1,023 bytes
returned exactly the 48 expected bytes. The host checked the retained
interval with the signed replay code, including exclusive progress
between the two barriers. It rejected 16 in-memory substitutions across
the generation, call, witnesses, return, barrier and subsequent denial.
This identifies the new occurrence, not the old unresolved FD.

**REFUSED_INCOMPLETE.** After close and reopen, the same leader stopped
at event 1817 on `read(17, …, 31)`, `NODE_UNCLASSIFIED_REGULAR_READ`.
Two matching duplicates and an independent metadata-only lookup in
the worker's root identified `/sys/fs/cgroup/system.slice/aragorn-pi-task-worker.service/memory.max`
(read-only cgroup2 mount 667, inode 6836, root-owned). All six threads
were stopped at event 1823. No result or later resume. No controller
bytes were read. The retained Node v24.22.2 libuv source
(`deps/uv/src/unix/linux.c`, `uv__get_cgroup2_memory_limits`) calls
`uv__read_uint64` on `memory.max`, then `memory.high`. The latter is
a prediction, not an observed file.

Both units ended with zero main and control PIDs, zero restarts and
no remaining cgroups. The private namespace and owned VM were removed;
the final Lima list was empty. Private SHA-256 pins:

- Manager: `5a5aaaa36dc7a1f737c6553c1ee0aaea22d1bd3b5ee5a8352f5698d3bcf1365e`.
- Archive (matching guest and host): `7da3dd9d1e7dffe7c1bc752e61d3a7eded42abb0dff41e17a514cdf8968b1771`.
- Refusal: `454a8171776766cde585dd23cbe949c09a52484fa01c36a8eb45e85125069f9b`.
- Host review: `5c671d8afe745f6e4c6f148003f912094e3a7c69565fbb2f9fd06c0c55e28977`.
- Excerpt review: `5879f5bd1db842c81c9b4f0f84b21f11b0d8282012ba98e67008ca4f807b9609`.

## Remaining gates

1. D2: useful pilot remains separately gated. B49 unchanged.
2. D3: the unit's controller files are not the process's membership file.
   A distinct scoped policy would have to bind each to the original
   worker's own unit and independently verify the ordered reads. Full
   entrypoint delivery and a subsequent fresh challenge remain unproved.
   This refusal excerpt is not a complete trace.
3. D4: verifier inventory and freeze still open.
4. D5: no acceptance or measurements.
