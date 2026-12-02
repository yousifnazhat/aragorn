"""The signed profile is nominated before observations, never by worker bytes."""
from hashlib import sha256
from pathlib import Path
from unittest import TestCase, mock

from aragorn import pi_core_task_readonly_owner as owner
from aragorn import pi_core_task_trace_store as store


class CapgetGrantTests(TestCase):
    def test_versions_cannot_exchange_their_authority(self):
        before=owner.observation_deployment(self_capget=False)
        after=owner.observation_deployment(self_capget=True)
        self.assertNotIn("capture_profile_digest",before)
        self.assertEqual(set(after)-set(before),{"capture_profile_digest"})
        self.assertRegex(after["capture_profile_digest"],r"^sha256:[a-f0-9]{64}$")
        boot="cbac6520-fcf1-4f33-9161-d07ca3952ee8"
        base=dict(scope=owner.SCOPE,boot_id=boot,observation_id="b"*64,claim_directory={},
                  not_before_unix_ns=1,expires_unix_ns=2)
        inputs=owner._Inputs(0)
        for v,profile,ok in [(1,before,True),(2,after,True),(2,before,False),(1,after,False),
                             (3,after,False),(2,after|{"capture_profile_digest":"sha256:"+"a"*64},False)]:
            grant=base|dict(schema=f"aragorn/local-fixed-worker-observation/v{v}",deployment=profile)
            with self.subTest(v=v,ok=ok), mock.patch.object(owner.os,"geteuid",return_value=0), \
                mock.patch.object(owner.os,"getegid",return_value=0), mock.patch.object(inputs,"read",return_value=grant), \
                mock.patch.object(owner.Path,"read_text",return_value=boot), mock.patch.object(owner.task.ledger,"_window"), \
                mock.patch.object(inputs,"guard"):
                if ok:
                    self.assertEqual(owner.read_grant(inputs,owner.canonical_digest(grant)),grant)
                else:
                    with self.assertRaises(ValueError):
                        owner.read_grant(inputs,owner.canonical_digest(grant))

    def test_reviewed_parser_and_replayer_files_match_source(self):
        from aragorn.pi_core_task_capget_profile import FILES, PROFILE_DIGEST
        src=Path(__file__).resolve().parents[1]
        for path,pin in FILES.items():
            with self.subTest(path=path):
                self.assertEqual(pin,"sha256:"+sha256((src/path).read_bytes()).hexdigest())
        self.assertEqual(PROFILE_DIGEST,owner.observation_deployment(self_capget=True)["capture_profile_digest"])

    def test_v2_replay_rejects_legacy_deployment_before_opening_evidence(self):
        digest=owner.canonical_digest(owner.observation_deployment(self_capget=False))
        reader=mock.Mock()
        with self.assertRaisesRegex(ValueError,"deployment"):
            store._replay_self_capget(reader,{},dict(expected_bindings=dict(deployment_digest=digest)))
        reader.read.assert_not_called()

    def test_health_nonce_is_bound_to_boot_and_one_shot_id(self):
        g=dict(schema=owner.SELF_CAPGET_GRANT,observation_id="a"*64,boot_id="b")
        self.assertRegex(owner.capget_nonce(g),r"^[a-f0-9]{64}$")
        self.assertEqual(len({owner.capget_nonce(x) for x in (g,g|{"boot_id":"c"},g|{"observation_id":"b"*64})}),3)
