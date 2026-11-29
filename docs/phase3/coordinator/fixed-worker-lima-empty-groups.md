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
