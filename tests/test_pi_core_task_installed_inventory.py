"""Only the signed fixed-task inventory may be joined to the originally held worker."""
import json
import os
from pathlib import Path
from unittest import TestCase, mock

from aragorn import pi_core_task_installed_inventory as inventory
from aragorn.oci_worker_protocol import canonical_json

from tests import test_pi_core_task_static_source as fixture


class FixedInstalledInventoryTests(TestCase):
    def setUp(self):
        self.fixture = fixture.StaticIntakeTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def test_substituted_payload_refuses_before_any_installed_root_is_opened(self):
        with self.fixture.prepare() as intake, mock.patch.object(inventory.roles.kernel,"_own") as opened:
            with self.assertRaisesRegex(ValueError, "fixed-task payload pin"):
                intake.prepare_installed_inventory(b"{}")
            opened.assert_not_called()
            self.assertFalse(intake.observer._executed)
            self.assertFalse(intake.observer._attached)
            with self.assertRaises(ValueError):
                intake.receipt()

    def test_payload_pin_is_the_published_task_guest_release(self):
        published = Path(__file__).resolve().parents[1] / "packaging/pi-core/task-guest-payload-v1.json"
        self.assertEqual(inventory.PAYLOAD_SHA256,json.loads(published.read_bytes())["payload_sha256"])

    def installed(self, intake, swap=None):
        # Use actual original descriptors for the join. No pretend trace, challenge or task.
        record = intake.receipt()
        base = inventory.roles.sources
        code = [dict(path=p,view="worker",**record["files"][p]) for p in (str(base.GATE_PATH),str(base.NODE_PATH))]
        entry = dict(path=base.ENTRY_PATH,readonly_view=True,**record["files"][base.ENTRY_PATH])
        if swap is not None:
            [r] = [r for r in [*code,entry] if r["path"] == swap]
            r["identity"] = dict(r["identity"], inode=r["identity"]["inode"]+1)
        expected = inventory.install.PreparedPiSourceInventories(canonical_json(dict(sources=[entry])),
            b"loaders",b"profile",canonical_json(dict(code=code)))
        self.fixture.h._mount,self.fixture.h._proc = 123,456
        root = os.open(self.fixture.temp,os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close,root)
        def checked_root(stack,parent,name,flags,mount):
            self.assertEqual((parent,name,mount),(self.fixture.h._proc,"root",self.fixture.h._mount))
            return root
        with mock.patch.object(inventory,"_source_plan",return_value={"fixed":"fixture"}), \
             mock.patch.object(inventory.roles.kernel,"_own",return_value=root), \
             mock.patch.object(inventory.roles.kernel,"_magic",side_effect=checked_root) as anchor, \
             mock.patch.object(inventory.install,"_directory",return_value={"inode":os.fstat(root).st_ino}), \
             mock.patch.object(inventory.install,"prepare_pi_source_inventories",return_value=expected) as read:
            result = intake.prepare_installed_inventory(b"fixture boundary")
        self.assertIs(result,expected)
        self.assertEqual(read.call_args.kwargs["worker_root_fd"],root)
        self.assertEqual(anchor.call_count,2)
        return result

    def test_preparation_joins_original_entry_gate_node_without_granting_health(self):
        with self.fixture.prepare() as intake:
            self.installed(intake)
            with self.assertRaisesRegex(ValueError,"not armed"): intake.require_active(intake.observer)
            self.assertFalse(intake.observer._executed)
            self.assertEqual(intake.observer._ranges[inventory.roles.sources.ENTRY_PATH],[])

    def test_identical_bytes_at_substituted_entry_gate_or_node_are_not_the_held_file(self):
        base = inventory.roles.sources
        for path in (base.ENTRY_PATH, str(base.GATE_PATH), str(base.NODE_PATH)):
            with self.subTest(path=path), self.fixture.prepare() as intake:
                with self.assertRaisesRegex(ValueError,"differs from original held file"):
                    self.installed(intake,path)
                with self.assertRaises(ValueError): intake.receipt()
