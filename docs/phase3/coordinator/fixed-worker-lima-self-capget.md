# D3: self-only capget verified; source delivery and health still open

Signed source `5276897c0c3993a053ae07313bbec0231f432ee9` adds an opt-in v2
observation grant and v3 trace, without changing the original worker bytes,
legacy syscall allowlist, timing limits or qualification gates. The grant
pins the capture and verifier sources (profile SHA-256
`eb95e42ca28c7a7f2b3277e7dca640dfdfc98caa88e9fc5e799f466b15e698e4`).
Only the original single-threaded Node leader may make an ABI-v3 query about
itself. The reader and verifier check the header, disjoint private-stack
buffers, paired stops, successful result, six returned zero 32-bit words,
and all five kernel capability masks at entry and exit. The query cannot
stand in for a later, independently nominated 100 ms challenge.

## Direct Lima result

One observation on the retained local Ubuntu 26.04 ARM64 image, systemd
259.5, `BindLogSockets=no`. No host share or default route during capture.
Boot `ca72ff09-a040-4b2c-b91a-9446a317e32b`, worker PID **2297**,
start ticks **23480**, invocation `e26e232d3e8d4b3fb2388f3f74dfbcf7`.

| Evidence on that generation | Result |
|---|---|
| Original gate to pinned Node | Confirmed by the retained exec stop and its digest. |
| Self-query | Entry 499 → CAPGET_ENTER 501 → syscall exit 503 → CAPGET_EXIT 505. Header explicitly named PID 2297. |
| Empty capabilities | Independent Mac replay of the private originals matched both kernel samples and all 24 returned zero bytes. One verified pair. |
| Later syscall 425 (`io_uring_setup`) | Stopped at entry, event 1187, `NODE_UNSUPPORTED_SYSCALL`. No claim it ran or created a ring. |
| Full pinned entrypoint read / fresh health | **Not proved.** The refusal archive is not a successful source replay; a capget result is not health. |

Both fixed units retired with zero MainPID, ControlPID and restarts and no
remaining cgroups or socket directories. The private archive matched on
guest and host before the owned VM was stopped and deleted. No other VM
was used. No provider, workload, quickstart or acceptance campaign ran.

SHA-256: guest/host archive
`08855ed2fe62c9fbf50ae8f234fa536c2ccfdee572a138a6854c8b7c5818a3e7`;
refusal sidecar `937c41de6528b5a10d018d0053b97689fd258c72c27d674c7a930fd871791c92`;
separate host finding `227edcc6a44066259891095f288d9a64c4f7a970e48c95b47ff287780ae93deb`.
The focused pipeline recorded the missing behavior first and then passed
21 checks (fingerprint `764d074c0dcf1553639c09b4edb7a5577795cead3cc6c2778c4aa61e5ab78cea`).
No unchanged live attempt was repeated.

Next decision: keep ring-based I/O forbidden. Investigate whether the pinned
Node/libuv can use its ordinary, observable file-read path without creating
a ring. If supported, bind that startup configuration in a reviewed successor
and prove it on a fresh generation: no ring created, complete pinned entrypoint
coverage, then a separate timely challenge. Do not add syscall 425 to the
ordinary allowlist or count an unsuccessful compatibility trial as a pass.
