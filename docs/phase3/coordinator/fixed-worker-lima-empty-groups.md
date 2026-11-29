# D3 local fixed worker: empty groups at both original stops

On direct Lima with the retained Ubuntu 26.04 ARM64 image (SHA-256
`3d8db37fa9a8a0c8676dfc0ee3eb41fd0049d66cb055a792bddc8f4123443ae1`),
systemd 259.5 loaded the signed successor (`3872657`). Both fixed units used
the original non-root DynamicUser identities. Only their fixed, read-only
pre-exec helpers received setup capabilities. Before exec the helpers cleared
supplementary groups and verified every capability set was empty. The
original guards and worker bytes were unchanged.

On boot `dc94889c-c7d3-42b0-8f78-36958dd0b2b2` the manager independently
sampled the kernel's first stops:

| Role | PID / start ticks | Real UID/GID | Supplementary groups | Capability sets | NoNewPrivileges |
|---|---|---|---|---|---|
| Worker (verified first gate PC) | 2332 / 61769 | 63522 / 63522 | empty | all five zero | yes |
| Fixed service (pinned interpreter and wrapper) | 2333 / 61770 | 64039 / 64039 | empty | all five zero | yes |

The observation-only owner refused `NODE_UNSUPPORTED_SYSCALL`. The first
diagnostic did not export the refused syscall number. Its start marker,
spent claim, installed comparison bytes and both stop samples are retained;
they do not prove an entrypoint read, a health challenge or an executed
task. The claim was not reused.

Both original units retired with no cgroup, MainPID/ControlPID zero and no
restarts. The socket directories were removed, the private evidence archive
matched on guest and Mac, and this VM was stopped and deleted. SHA-256:

- Original stdout: `479c5fe205e8706742bd62558f837ba0e935ed4bcecc1a573d934331d3baf78e`
- Terminal-state readback: `c4b7fa58177973907eadfde6ec2ee39bdc1a2a17e304f9d28b929beb3ab984b4`
- Original custody archive: `cf5faf52e5f8501771cdc1e757c7e6b6adc3192a4e7429ae03ba9cab8de8c8c1`

Only the three affected offline stages ran on Python 3.12 (16 + 2 + 18
checks passed). An initial invocation with Apple's Python 3.9 failed on
unsupported slotted dataclasses; those fingerprints were retained, not retried.
No host shares, default network route during observation, cloud, provider,
task dispatch, quickstart or Phase 3 acceptance run.

## Where startup stops after the group fix

Diagnostic successor `301063a` retains bounded original refusal evidence
before retirement; its focused source-capture stage passed 19 checks. It
does not change syscall admission or deadlines. On a separate disposable
boot (`e388ae66-5c29-402d-8b43-1a4254f720db`) the two new roles again
satisfied the credential guard. Worker PID 2241, start ticks 19290, invocation
`961d022213ae45ef9dd53533ad893778`, reached the pinned Node executable
(`b4855de8c4781130b722ceaec9718fed77cca3eed2e5cfc5455e267c0b9ee3b0`).
After shutdown, a separate Mac reader matched the first stop, original exec
stop (event 10; recorded exec at 11), and refused syscall-entry event 499 to
that generation, including the digest of the original exec stop.

The guest ARM64 headers identify syscall 90 as **capget**. Its entry was
stopped, with no return value or evidence of the requested target. The
current reader and independent replay both reject the operation. A general
allow-list change could also incorrectly count it as ordinary challenge
progress. The next decision is a versioned self-only query contract, not
a rerun: prove its actual subject and data, reject foreign and ambiguous
targets, and do not let it substitute for source consumption or health.
Neither run verified the entrypoint read or a fresh challenge.

The second run had no task release or restart. Both original units had zero
PIDs and no cgroups, the socket directories were removed, and the guest was
stopped and deleted after the private archive matched on guest and Mac.
SHA-256: refusal sidecar `f7e794975a70f8520a8a23891b0856c4e4f9623441a310329fc407bb6a798a5a`;
archive `733a0d1590c8ee0a8d69e47629c12f3eb058b1a418635b65bfce2caf167eca4e`.
