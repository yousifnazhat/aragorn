"""Host-only projection for an explicitly approved, signed linked-Node release.

Nothing in the live worker or a retained trace selects this profile. The caller
must nominate the exact reviewed commit out of band, including during replay.
No files are installed or executed here.
"""
from hashlib import sha256
import json
import re
import subprocess

from .oci_worker_protocol import canonical_digest, canonical_json
from .pi_core_state_admission import _keys, _need


BASE = "c375d07bb80fce4c790b0a94c5e50371c6316b80"
DIR = "packaging/pi-core/node-no-ring-v1/"
OWNER = DIR + "linked-node-owner-release.json"
VERIFIER = DIR + "linked-node-independent-review.json"
GRANT = "aragorn/local-linked-worker-observation/v1"
_PREFIX = "src/aragorn/pi_core_task_"
_BASE_NODE = "b4855de8c4781130b722ceaec9718fed77cca3eed2e5cfc5455e267c0b9ee3b0"
_BASE_PAYLOAD = "57284c68ac3785e694cbc06dde9b3c5449df7d552f6316e6d6474e4d296ce3dc"
_BASE_RUNTIME = "b4c9e04a9076375bfdc7514a2378096f52601c6933e9f79fdf99301477ef43b1"
_NODE_PATH = "/var/lib/aragorn/pi-task-runtime/node/bin/node"
_FIELDS = ("node_sha256", "node_bytes", "payload_sha256", "build_receipt_sha256")


def _sha(raw):
    return sha256(raw).hexdigest()


def _nomination(raw, kind):
    _need(type(raw) is bytes and 0 < len(raw) <= 2048, "missing linked runtime nomination")
    row = json.loads(raw)
    _keys(row, ("schema", *_FIELDS))
    _need(raw in (canonical_json(row), canonical_json(row) + b"\n") and
          row.pop("schema") == "aragorn/linked-node-" + kind + "/v1",
          "noncanonical or wrong linked runtime nomination")
    _need(type(row["node_bytes"]) is int and 64 <= row["node_bytes"] <= 128 << 20,
          "linked runtime exceeds worker bound")
    for name in ("node_sha256", "payload_sha256", "build_receipt_sha256"):
        pin = row[name]
        _need(type(pin) is str and re.fullmatch(r"[0-9a-f]{64}", pin) and int(pin, 16),
              "invalid linked runtime pin")
    _need(row["node_sha256"] != _BASE_NODE and row["payload_sha256"] != _BASE_PAYLOAD,
          "predecessor is not the no-ring successor")
    return row


def _material(pins, node, payload, receipt):
    _need(type(node) is bytes and len(node) == pins["node_bytes"] and
          node[:7] == b"\x7fELF\x02\x01\x01" and node[16:18] in (b"\x02\0", b"\x03\0") and
          node[18:20] == b"\xb7\0" and _sha(node) == pins["node_sha256"],
          "wrong linked Linux ARM64 executable")
    _need(type(receipt) is bytes and 0 < len(receipt) <= 1 << 20 and
          _sha(receipt) == pins["build_receipt_sha256"], "different reviewed build provenance")
    _need(type(payload) is bytes and 0 < len(payload) <= 1 << 20 and
          _sha(payload) == pins["payload_sha256"], "different reviewed installed payload")
    manifest = json.loads(payload)
    _need(canonical_json(manifest) == payload, "noncanonical installed payload")
    targets = [r for r in manifest["entries"] if r["path"] == _NODE_PATH]
    _need(len(targets) == 1 and targets[0]["size"] == len(node) and
          targets[0]["sha256"] == pins["node_sha256"], "missing or substituted installed Node")
    # The approved change affects only the task worker ELF. Reconstruct the
    # exact predecessor manifest to exclude changes to loaders, gate or Pi.
    targets[0].update(size=123378856, sha256=_BASE_NODE)
    _need(_sha(canonical_json(manifest)) == _BASE_PAYLOAD, "unreviewed worker payload delta")


def _one(raw, before, after):
    a, b = before.encode("ascii"), after.encode("ascii")
    _need(raw.count(a) == 1, "signed linked manager template differs")
    return raw.replace(a, b)


def _project(read_base, owner, replay, ref):
    runtime = canonical_digest(dict(schema="aragorn/fixed-task-linked-runtime/v1", **owner))
    def base(name):
        return read_base(_PREFIX + name + ".py")
    changes = {}
    def change(name, *pairs):
        raw = base(name)
        for old, new in pairs:
            raw = _one(raw, old, new)
        changes[name] = raw
    change("owner_roles", (_BASE_NODE, owner["node_sha256"]))
    change("installed_inventory", (_BASE_PAYLOAD, owner["payload_sha256"]))
    change("readonly_owner",
           ("aragorn/local-fixed-worker-observation/v2", GRANT),
           ('g["schema"] in ("aragorn/local-fixed-worker-observation/v1",SELF_CAPGET_GRANT)',
            'g["schema"] == SELF_CAPGET_GRANT'),
           ("aragorn/local-capget-health-nonce/v1", "aragorn/local-linked-health-nonce/v1"),
           ('"sha256:' + _BASE_RUNTIME + '"', repr(runtime)),
           ('deployment=dict(image_digest=IMAGE,', 'deployment=dict(linked_release_commit=' + repr(ref) +
            ',linked_runtime_digest=RUNTIME,image_digest=IMAGE,'))
    change("entry_replay",
           ('NODE_ARGV[0]:"sha256:"+NODE_SHA256', 'NODE_ARGV[0]:"sha256:' + replay["node_sha256"] + '"'),
           ('cas = replay_inputs["evidence_cas"]',
            '_require(capget_profile is not None and replay_inputs["expected_bindings"]["runtime_digest"] == '
            + repr(runtime) + ', "LINKED_RUNTIME_RELEASE_REQUIRED")\n    cas = replay_inputs["evidence_cas"]'))
    # Derive changed module pins solely from frozen templates and nominated
    # release fields. Never inventory a running manager's files to trust them.
    change("capget_profile",
           ("FILES = {", "FILES = {" + "".join(
               '\n    "' + _PREFIX + n + '.py": "sha256:' + _sha(changes[n]) + '",'
               for n in ("owner_roles", "installed_inventory"))),
           *[(_sha(base(n)), _sha(changes[n])) for n in ("readonly_owner", "entry_replay")],
           ("aragorn/fixed-worker-self-capget-profile/v1", "aragorn/fixed-worker-linked-capget-profile/v1"))
    return {_PREFIX + k + ".py": v for k, v in changes.items()}


def prepare_linked_manager(repository, *, approved_release_commit, node, payload, build_receipt):
    """Return five source replacements for a *separate* signed manager package.

    Both fixed-path nominations must already exist in the explicitly selected
    signed revision. A signed HEAD, new local file or observed ELF on its own
    is not release authority. The source guard and replay algorithms stay fixed.
    """
    ref = approved_release_commit
    _need(type(ref) is str and re.fullmatch(r"[0-9a-f]{40}", ref) and ref != BASE,
          "exact independently nominated signed successor commit required")
    def git(*args):
        return subprocess.check_output(("/usr/bin/git", "--no-replace-objects", "-c", "protocol.allow=never",
                                        "-C", str(repository), *args), stdin=subprocess.DEVNULL, timeout=10)
    git("merge-base", "--is-ancestor", BASE, ref)
    git("merge-base", "--is-ancestor", ref, "refs/heads/main")
    git("verify-commit", ref)
    def read(commit, path):
        return git("cat-file", "blob", commit + ":" + path)
    owner = _nomination(read(ref, OWNER), "owner-release")
    replay = _nomination(read(ref, VERIFIER), "independent-review")
    _need(owner == replay, "owner and independently reviewed runtime differ")
    _material(owner, node, payload, build_receipt)
    return _project(lambda path: read(BASE, path), owner, replay, ref)
