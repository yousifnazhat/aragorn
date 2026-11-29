"""A fixed worker's old and successor records may not exchange launch identities."""
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from aragorn import pi_core_task_entry_replay as replay, pi_core_task_group_launch_profile as groups
from aragorn import pi_core_task_owner_roles as roles
from aragorn.oci_worker_protocol import canonical_digest
from tests import test_pi_core_task_entry_replay as original


class GroupLaunchReplayTests(unittest.TestCase):
    def test_packaged_units_and_both_helpers_match_overlay_and_independent_reader(self):
        folder = Path(__file__).resolve().parents[1]/"packaging/pi-core/task-group-launch-v2"
        manifest = json.loads((folder/"manifest.json").read_bytes())
        self.assertEqual(manifest["base_payload_sha256"],
                         json.loads((folder.parent/"task-guest-payload-v1.json").read_bytes())["payload_sha256"])
        expected = {roles.WORKER_UNIT:groups.WORKER_UNIT_DIGEST,roles.binding._UNIT:groups.SERVICE_UNIT_DIGEST,
                    **{installed:pin for installed,_,pin in groups.HELPERS}}
        self.assertEqual(manifest["files"],expected)
        self.assertEqual(canonical_digest(manifest),groups.PROFILE_DIGEST)
        self.assertEqual(replay._GROUP_LAUNCH,groups.PROFILE_DIGEST)
        for unit,pin in ((roles.WORKER_UNIT,groups.WORKER_UNIT_DIGEST),(roles.binding._UNIT,groups.SERVICE_UNIT_DIGEST)):
            self.assertEqual("sha256:"+hashlib.sha256((folder/Path(unit).name).read_bytes()).hexdigest(),pin)
        self.assertEqual(replay._GROUP_WORKER_UNIT,groups.WORKER_UNIT_DIGEST)
        self.assertTrue(roles._group_successor(roles.group_service_code()))
        self.assertFalse(roles._group_successor(dict(roles.SERVICE_CODE)))
        with self.assertRaises(ValueError):
            roles._group_successor(roles.group_service_code() | {"wrapper_digest":"sha256:"+"0"*64})

    def test_substituted_helper_or_replaced_readonly_view_refuses(self):
        pins = {visible:pin for _,visible,pin in groups.HELPERS}
        paths = {(pid,visible):visible for pid,(_,visible,_) in zip((101,102),groups.HELPERS)}
        paths.update({(1,installed):visible for installed,visible,_ in groups.HELPERS})
        with ExitStack() as stack, patch.object(roles,"_view",side_effect=lambda s,p,path: paths[p,path]), \
             patch.object(roles,"_same_file",side_effect=lambda a,b:a==b), \
             patch.object(roles.sources,"_hash",side_effect=lambda f,*_: (pins[f],{"inode":f})), \
             patch.object(roles.sources,"_protected_file",side_effect=lambda f,*_:{"inode":f}), \
             patch.object(roles.os,"fstat",return_value=SimpleNamespace(st_mode=0o100555)):
            guard = roles._hold_group_launch(stack,101,102,123)
            guard(stack)
            installed,_,_ = groups.HELPERS[0]
            with patch.dict(paths,{(1,installed):"replaced"}), self.assertRaises(ValueError):
                guard(stack)
            for _,visible,_ in groups.HELPERS:
                with patch.dict(pins,{visible:"sha256:"+"0"*64}), self.assertRaises(ValueError):
                    roles._hold_group_launch(stack,101,102,123)

    def fixture(self):
        case = original.StaticEntryReplayTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        return case

    def test_launch_profile_is_selected_by_the_externally_pinned_record(self):
        case = self.fixture()
        # The exact recorded v1 unit must not be accepted as a v2 launch.
        case.binding.update(schema="aragorn/static-task-source-binding/v2",
                            launch_profile_digest="sha256:"+"0"*64)
        with self.assertRaisesRegex(ValueError,"STATIC_REPLAY_LAUNCH_PROFILE"):
            case.verify()
        case.binding["launch_profile_digest"] = groups.PROFILE_DIGEST
        with self.assertRaisesRegex(ValueError,"STATIC_REPLAY_PACKAGE_DIGEST"):
            case.verify()

    def test_successor_keeps_all_entry_read_checks_and_relinks_original_sidecars(self):
        case = self.fixture()
        case.binding.update(schema="aragorn/static-task-source-binding/v2",launch_profile_digest=groups.PROFILE_DIGEST)
        case.binding["files"][roles.WORKER_UNIT]["digest"] = groups.WORKER_UNIT_DIGEST
        with self.assertRaisesRegex(ValueError,"STATIC_REPLAY_AUTHORIZATION"):
            case.verify()
        case.auth["binding_digest"] = canonical_digest(case.binding)
        case.exec["authorization_digest"] = canonical_digest(case.auth)
        case.link["exec_digest"] = canonical_digest(case.exec)
        result = case.verify()
        self.assertEqual(result["entrypoint_bytes"],398741)
        self.assertFalse(result["sensor_health_verified"])
