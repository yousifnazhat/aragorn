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
