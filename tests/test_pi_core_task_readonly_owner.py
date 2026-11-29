"""An observation grant is not a task or a reusable systemd nomination."""
import unittest
from unittest.mock import patch


class ObservationScopeTests(unittest.TestCase):
    def test_no_effect_api_can_be_promoted_to_task_authority(self):
        from aragorn.pi_core_task_readonly_owner import _ReadOnlyOwner
        owner = object.__new__(_ReadOnlyOwner)
        for operation in (owner.release, owner.measure, owner.guard):
            with self.subTest(operation=operation.__name__), self.assertRaisesRegex(ValueError, "observation only"):
                operation()

    def test_release_must_pin_this_boot_scope_and_exact_launch_overlay(self):
        from aragorn import pi_core_task_readonly_owner as owner
        inputs = owner._Inputs(0)
        boot = "cbac6520-fcf1-4f33-9161-d07ca3952ee8"
        base = dict(schema="aragorn/local-fixed-worker-observation/v1", scope=owner.SCOPE, boot_id=boot,
                    observation_id="a"*64, claim_directory={}, not_before_unix_ns=1, expires_unix_ns=2,
                    deployment=dict(image_digest=owner.IMAGE,launch_profile_digest=owner.launch.PROFILE_DIGEST,
                                    base_payload_digest="sha256:"+owner.PAYLOAD_SHA256))
        for field,value in ((None,None),("scope","run-task"),("boot_id","stale"),("observation_id","again"),
                            ("deployment",base["deployment"]|{"launch_profile_digest":"sha256:"+"0"*64})):
            doc = base if field is None else base|{field:value}
            with self.subTest(field=field), patch.object(owner.os,"geteuid",return_value=0), \
                 patch.object(owner.os,"getegid",return_value=0), patch.object(inputs,"read",return_value=doc), \
                 patch.object(owner.Path,"read_text",return_value=boot), patch.object(owner.task.ledger,"_window"), \
                 patch.object(inputs,"guard"):
                if field is None:
                    self.assertEqual(owner.read_grant(inputs,owner.canonical_digest(doc)),doc)
                else:
                    with self.assertRaises(ValueError):
                        owner.read_grant(inputs,owner.canonical_digest(doc))
