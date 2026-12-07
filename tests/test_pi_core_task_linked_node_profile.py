"""Offline release selection and historical-template projection, not ELF proof."""
import ast
from hashlib import sha256
from pathlib import Path
import unittest
from unittest.mock import patch

from aragorn import pi_core_task_linked_node_profile as linked
from aragorn.oci_worker_protocol import canonical_json


ROOT = Path(__file__).resolve().parents[1]


def pin(data):
    return sha256(data).hexdigest()


def record(kind, **pins):
    return canonical_json(dict(schema="aragorn/linked-node-" + kind + "/v1", **pins))


class LinkedNodeProfile(unittest.TestCase):
    def setUp(self):
        self.ref = "a" * 40  # Test-only two-party nomination; not a released commit.
        self.pins = dict(node_sha256=pin(b"fixture ELF"), node_bytes=256,
                         payload_sha256=pin(b"fixture payload"), build_receipt_sha256=pin(b"fixture build"))

    def test_unselected_head_and_base_refuse_before_material_or_git(self):
        with patch.object(linked.subprocess, "check_output", side_effect=AssertionError("git")):
            for name in ("HEAD", "main", None, linked.BASE):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "nominated"):
                    linked.prepare_linked_manager(ROOT, approved_release_commit=name,
                                                  node=b"", payload=b"", build_receipt=b"")

    def test_mismatched_independent_approval_refuses_before_material_or_projection(self):
        def git(argv, **kwargs):
            if "cat-file" in argv:
                if argv[-1] == self.ref + ":" + linked.OWNER:
                    return record("owner-release", **self.pins)
                self.assertEqual(argv[-1], self.ref + ":" + linked.VERIFIER)
                return record("independent-review", **{**self.pins, "node_sha256":pin(b"other")})
            return b""
        with patch.object(linked.subprocess, "check_output", side_effect=git) as command:
            with self.assertRaisesRegex(ValueError, "independently reviewed"):
                linked.prepare_linked_manager(ROOT, approved_release_commit=self.ref,
                                              node=b"", payload=b"", build_receipt=b"")
            self.assertEqual([c.args[0][-1] for c in command.call_args_list][-3:],
                             [self.ref, self.ref + ":" + linked.OWNER, self.ref + ":" + linked.VERIFIER])

    def test_relocatable_object_and_non_node_payload_delta_do_not_admit(self):
        elf = bytearray(256)
        elf[:7], elf[16:20] = b"\x7fELF\x02\x01\x01", b"\x01\0\xb7\0"
        with self.assertRaisesRegex(ValueError, "executable"):
            linked._material({**self.pins, "node_sha256":pin(elf)}, bytes(elf), b"", b"fixture build")
        elf[16] = 3
        payload = canonical_json(dict(entries=[dict(path=linked._NODE_PATH, size=256, sha256=pin(elf))]))
        pins = {**self.pins, "node_sha256":pin(elf), "payload_sha256":pin(payload)}
        with self.assertRaisesRegex(ValueError, "provenance"):
            linked._material(pins, bytes(elf), payload, b"other receipt")
        with self.assertRaisesRegex(ValueError, "payload delta"):
            linked._material(pins, bytes(elf), payload, b"fixture build")

    def test_projection_pins_both_sides_and_only_selects_the_new_grant(self):
        # Exercise the fixed source transformations on the actual predecessor
        # code. Synthetic pin strings below never go through the release API.
        sources = linked._project(lambda path: (ROOT / path).read_bytes(), self.pins, self.pins, self.ref)
        def source(name):
            return sources[linked._PREFIX + name + ".py"]
        for path, raw in sources.items():
            compile(raw, path, "exec")
        self.assertIn(self.pins["node_sha256"].encode(), source("owner_roles"))
        self.assertIn(self.pins["node_sha256"].encode(), source("entry_replay"))
        self.assertIn(self.pins["payload_sha256"].encode(), source("installed_inventory"))
        self.assertNotIn(b"local-fixed-worker-observation/v", source("readonly_owner"))
        self.assertIn(linked.GRANT.encode(), source("readonly_owner"))
        self.assertIn(self.ref.encode(), source("readonly_owner"))
        tree = ast.parse(source("capget_profile"))
        files = ast.literal_eval(next(n.value for n in tree.body if isinstance(n, ast.Assign)
                                      and n.targets[0].id == "FILES"))
        for name in ("owner_roles", "installed_inventory", "entry_replay", "readonly_owner"):
            self.assertEqual(files[linked._PREFIX + name + ".py"], "sha256:" + pin(source(name)))
