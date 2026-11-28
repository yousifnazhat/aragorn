# D3 local fixed worker: Ubuntu 26.04 first stop, not source consumption

One disposable direct Lima ARM64 guest used the already retained Ubuntu image
SHA-256 `3d8db37fa9a8a0c8676dfc0ee3eb41fd0049d66cb055a792bddc8f4123443ae1`.
No quickstart, provider, workload or acceptance run was performed. No host
directory was mounted. The guest had no default network route during the check.

Systemd 259.5 loaded the exact packaged worker fragment without drop-ins;
the manager reported `BindLogSockets=no` and D-Bus independently returned
`b false`. Both fixed unit files were on read-only mounts in PID 1's view.
The staged Node, gate, 398741-byte entrypoint, service interpreter and wrapper
matched the retained task package. These were installer reads, not Pi reads.

One bounded start of the two fixed units reached the worker's **first** gate
stop. The original single-threaded PID 2348 (start ticks 186392) had all
capability sets empty and NoNewPrivileges set, but primary GID 63522 also
appeared in its supplementary list. The existing bounded-credentials guard
requires the list to be empty. The companion exited 126; its generic refusal
does not establish which internal check failed. No slot was issued, tracer
attached, worker resumed, or Node exec observed. No source or health pass.
Both units ended with MainPID and ControlPID zero, empty cgroups and zero
restarts. The socket directories disappeared; the VM was stopped and deleted.

Source commit `e5b8af314a7c5d3fbf38cc2e692405ef83fd2da4` adds the
protected-input-to-observer handoff and binds the signed package inventory to
the original stopped-worker file descriptions. Two focused offline stages
passed (4 inventory checks, 5 owner checks). Their results are not live
acquisition. Raw guest output is retained privately; SHA-256:

| Output | SHA-256 |
| --- | --- |
| Loaded worker unit | `efa924c29c258c24c5efbf4f7690974664be851e0d959c497c9b79d9f7405349` |
| Installed pins and read-only mounts | `96443ab4278d182e38609c6cd19d409b7801ad05b21cadf0782cf4cd7b9b48c2` |
| Original stops and refusal | `26104953f312b219434bfcc8ca0dbfcc299084e04e7a9e4a1a9641d894686e37` |
| Terminal unit and journal readback | `c95645a16bc1396f597b9204dab13701c158b1d998347ab1f4092854f7079b2f` |

Next acceptance: make both fixed roles reach their original stops with the
approved credential shape. Do not treat a repeated primary GID as an empty
list or grant the runtime extra privilege. With that prerequisite satisfied,
the fixed owner still needs an observation-scoped invocation and an active
reader: retain complete entrypoint ranges and a fresh per-thread challenge on
that same generation, and independently verify them. Do not repeat the
unchanged guest attempt or count this bounded result toward D3 qualification.
