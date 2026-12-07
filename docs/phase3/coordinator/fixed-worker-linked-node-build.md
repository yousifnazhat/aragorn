# D3: maintained Linux ARM64 Node build and release boundary

Downstream maintenance is approved **only** for the managed Linux ARM64
profile. The Pi code, effective confinement, syscall guard, original payload
and historical replay remain unchanged. When upgrading Node, authenticate
the new upstream source and inspect the effect of rebasing the patch; do not
carry the old executable's approval forward.

The [source-only predecessor](fixed-worker-node-no-ring-source.md) proved a
libuv object. The [full build recipe](../../../packaging/pi-core/node-no-ring-v1/build-full.sh)
uses native Debian 12 GCC/G++ and bundled dependencies, including ICU. The
[build input record](../../../packaging/pi-core/node-no-ring-v1/full-builder.json)
names the exact local ARM64 image, inputs and bounds; make runs offline as a
non-root user with no capabilities, no repo/home/socket mount, read-only root
and one private writable build directory. No installed Node is used in place
of the newly linked output. Never restart an interrupted or failed build on
unchanged inputs or prune unrelated Docker resources.

## Gates after linking

1. Match the builder's digest to independently read-back executable bytes.
   The [offline inspector](../../../scripts/check_pi_core_managed_node_elf.py)
   checks ELF architecture, interpreter, recursive needed libraries and
   versioned imports against the reviewed worker OS, **not** the Ubuntu guest.
   Collect the linked loop initializer listing and its caller. Missing
   symbols, unreviewed calls or unsupported transfers refuse. The static check
   describes that entry path; it is not a general verifier of arbitrary
   code, future dynamic loads or live behavior.
2. Select the exact signed versioned release in the launcher and the separate
   replay process. [Release preparation](../../../src/aragorn/pi_core_task_linked_node_profile.py)
   requires matching owner and verifier nominations, the exact linked ELF,
   build receipt and installed payload. Reversing **only** the Node hash and
   size must reconstruct the original payload manifest. The old profile
   must still replay its own evidence; the candidate must not select itself.
3. Only then stage one owned direct-Lima observation on the previously
   verified ARM64 guest. Require both roles' expected stopped generations,
   actual time-bounded contiguous pinned-entrypoint coverage, followed by
   a distinct fresh challenge, retained and independently replayed after
   retirement. A refusal is evidence, not a successful health or D3 result.

The new parser stage passed three cases (fingerprint
`7e5b00ef6b7efafbe8fdb3b049419c36884dd4803ca13fce94b4d68eeeea0499`).
The new release-selection stage passed four (fingerprint
`9a18523c743b0ecdbb264fc5cc4c740a77d689adfe500afcb64b97fa82f2f528`).
Neither ran Node or nominated a digest. An actual release and guest result
require separate records; D2 pilot and final D5 acceptance remain held.
