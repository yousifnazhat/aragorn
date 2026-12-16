# D3 fixed worker: held-read refusal evidence

The retired observation at 65a9207 recorded a 1,024-byte read request on FD 17,
not the file behind it. The descriptor number is process-local and reusable.
No future observation retroactively identifies that descriptor.

The diagnostic manager keeps the signed ae6b39f linked runtime, gate, Pi,
launch profile and grant scope. Only the signed refusal mixin, the capture
class wiring and corresponding profile pins differ from the prepared manager.
The packager and independent host reviewer must verify the nominated commit
and ancestry and supply blobs from that commit, not the checkout or guest.
Neither the host projector nor the new verifier is a guest input.

After the existing read guard refuses the worker leader, and only at that
original all-thread stop, the manager compares its still-held duplicate
with a second pidfd duplicate by open description. It samples metadata only.
For procfs, the independent candidate is a fixed O_PATH lookup of the held
worker's numeric PID/maps through its own root and proc mount. No maps
contents, arbitrary path, new permission, new deadline or resume is involved.
The original error and retirement path take precedence over diagnostics.

The v2 sidecar embeds the exact read stop, all final thread stops and the
barrier alongside the previous exec and self-capget selection. The host
pins the archive and raw bytes, checks the release, grant, claim, retirement
and self-capget interval, and verifies the refusal against those independent
expectations. A missing witness, substitution or loss of custody cannot
establish the maps identity. This selected trace cannot prove entrypoint
delivery, fresh health, task execution or qualification.

## Offline checks

Only the three new stages in the task-owner pipeline ran:

- `pi-core-fixed-refusal-projection`: 2 passed (`6e20b9424095`).
- `pi-core-fixed-held-read`: 5 passed (`c6696dac09a7`).
- `pi-core-fixed-held-read-replay`: 7 passed (`747d86e00710`).

The original missing-projection failure (`28e91b374b9f`) and the incomplete
mock stat record (`f76d054378e2`) are retained. No predecessor was rerun.

## First packaging attempt: incomplete; preserved

Source `92e40ba`, merge `42dd6d7`: in the isolated Lima guest the worker
again requested 1,024 bytes on FD 17 (stop 1673). The package emitted v1,
so host replay rejected the missing fields (`SOURCE_REPLAY_FIELDS`).
No object identity or health conclusion follows. Both roles retired, the
namespace and owned VM were removed, and the private guest/host archive
SHA-256 was `c3bc00ba0b00fa470bebb7a72e49e3e88c3a04b02741448d949238023669485d`.

The projected concrete class's existing v1 writer took precedence over the
new inherited writer. Exercising that exact projected class instead of a
test-only subclass reproduced the missing field (`82b6c08b76fa`). The
successor puts the diagnostic before the original capture implementation
in the method lookup order. The corrected packaged capture (5 checks,
`8ab37b83c630`) and projection (2 checks, `0ec4c65e24e3`) passed. The
unchanged independent verifier and runtime were not rebuilt or retested.

## Corrected Lima observation: identified, still refused

Source `c805856`, merge `f3f21a5`. One different, signed observer package
was staged after disposal of the first guest. The retained worker payload
was unchanged. The fresh, dedicated ARM64 guest had no host shares or default
routes for the observation. The effective worker settings before startup
were `BindLogSockets=no` and `ActiveState=inactive` on systemd 259.5.

Independent replay after retirement verified the pinned Node exec and one
completed self-only capability query. On that same worker (PID 2318, start
ticks 14762), stop 1669 was ARM64 read(17, ..., 1024). All six threads were
stopped at barrier 1675. The original duplicate and its open-description
recheck matched the separately resolved worker-view procfs PID/maps object:
device 0:61, inode 22738, mount 578. This identifies the worker's own
`/proc/self/maps` object, not the spelling passed to open or the identity
of a previous run's FD. The object belonged to the unprivileged worker
(UID/GID 63522) and its mount lacked the read-only flag. Those are the two
failed checks. No contents of the refused file were collected, and the
denied read was not resumed.

Five in-memory changes to the actual retained record were rejected even
after recomputing each candidate's outer digest: the reported FD, the raw
read argument, leader start ticks, the second duplicate's inode, and the
worker-view witness inode. The changed stops also had their inner digests
recomputed. Original archive and external nominations remained fixed.

Private SHA-256 evidence:

- Guest and host archive: `8520fb0d4f1a0d1e071aa65028366bf0d66b873e1e99d817a144e9031746811d`.
- Raw v2 refusal: `95820fec03f1d1d8a7631de30de83258694824640f5c99a97683586fa230fd77`.
- Host review: `5f3359fdfb74ebcce6efae8d3785c44b80cb220ed931eb182dab1fb95e9fd2b4`.

Both roles were retired by signal, with zero main and control PIDs,
no remaining cgroups and no restarts. The private namespace and owned VM
were removed. No task, provider call or acceptance campaign ran.

**Decision required:** avoid this kernel input in the managed runtime or
specify a separate, narrowly verified self-maps startup policy. The current
guard remains unchanged. This refusal proves neither full entrypoint
delivery nor a fresh health challenge. Both remain required, in order, on
the same generation. Do not repeat this capture unchanged.
