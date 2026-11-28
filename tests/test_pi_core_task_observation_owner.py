"""Fixed-path admission for the original task observer (no Linux processes needed)."""
from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from aragorn import pi_core_task_observation_owner as observer
from aragorn.oci_worker_protocol import canonical_digest
from aragorn.pi_core_coordinator_entry import _Inputs, PiCoordinatorEntryError


class FixedObservationOwnerTests(unittest.TestCase):
    def setUp(self):
        self.nomination = {"guest": "nominated"}
        self.ticket = {"environment_digest": canonical_digest(self.nomination),
                       "manager_peer": [678, 0, 0], "request": {"mode": "baseline"}}
        self.inputs = _Inputs(0)
        self.original, self.publish = object(), Mock()
        self.held = Mock()
        self.held.source_binding.observer = self.original
        self.payload = b"offline package fixture"
        self.enter_patch(patch.object(observer, "PAYLOAD_SHA256", sha256(self.payload).hexdigest()))
        self.order = []
        self.held.source_binding.prepare_installed_inventory.side_effect = lambda raw: self.order.append(("inventory",raw))
        self.held.bind_static_tracer.side_effect = lambda: (self.order.append(("bind",)) or
                                                             self.held.bind_static_tracer.return_value)
        self.held.bind_static_tracer.return_value = SimpleNamespace(observer=self.original)
        self.closed = []
        @contextmanager
        def hold(**kwargs):
            try:
                yield self.held
            finally:
                self.closed.append(True)
        self.hold = self.enter_patch(patch.object(observer.owner, "hold_task_owner", side_effect=hold))
        self.enter_patch(patch.object(observer, "os", SimpleNamespace(getpid=lambda:678,
                             geteuid=lambda:0, getegid=lambda:0)))
        self.inputs.read = Mock(side_effect=self.read)
        self.inputs.guard = Mock()
        self.seal()

    def enter_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def seal(self):
        self.release = {"ticket_digest": canonical_digest(self.ticket)}
        self.pin = canonical_digest(self.release)
        self.docs = {observer.owner.RELEASE: self.release, observer.TICKET: self.ticket,
                     observer.NOMINATION: self.nomination}

    def read(self, path, pin, maximum):
        if path not in self.docs or canonical_digest(self.docs[path]) != pin:
            raise PiCoordinatorEntryError("protected input absent or changed")
        return deepcopy(self.docs[path])

    def bind(self):
        return observer.hold_released_static_observer(inputs=self.inputs, release_pin=self.pin,
                                                      publish=self.publish, payload_raw=self.payload)

    def test_only_follow_protected_digests_and_bind_original(self):
        with self.bind() as (task, original):
            self.assertIs(task, self.held)
            self.assertIs(original, self.original)
            self.assertFalse(self.closed)
        self.assertTrue(self.closed)
        self.assertEqual(self.order, [("inventory", self.payload), ("bind",)])
        self.assertEqual([(call.args[0], call.args[1]) for call in self.inputs.read.call_args_list], [
            (observer.owner.RELEASE, self.pin), (observer.TICKET, canonical_digest(self.ticket)),
            (observer.NOMINATION, canonical_digest(self.nomination))])
        self.assertEqual(str(observer.TICKET), "/etc/aragorn/approvals/fixed-task-ticket.json")
        self.assertEqual(str(observer.NOMINATION), "/etc/aragorn/approvals/fixed-task-guest.json")
        self.hold.assert_called_once_with(inputs=self.inputs, release_pin=self.pin, ticket=self.ticket,
                                         nomination=self.nomination, publish=self.publish)
        self.held.bind_static_tracer.assert_called_once_with()
        self.held.release.assert_not_called()

    def test_substituted_payload_does_not_spend_or_bind(self):
        self.payload += b"changed"
        with self.assertRaisesRegex(ValueError,"payload pin"), self.bind():
            self.fail("changed guest inventory escaped")
        self.hold.assert_not_called()
        self.assertEqual(self.order,[])

    def test_changed_or_missing_companion_never_reaches_owner(self):
        for path in (observer.TICKET, observer.NOMINATION):
            for change in ("missing", "substituted"):
                with self.subTest(path=path, change=change):
                    self.seal()
                    self.docs.pop(path)
                    if change == "substituted":
                        self.docs[path] = {"substituted": True}
                    with self.assertRaises(PiCoordinatorEntryError), self.bind():
                        self.fail("substitution reached observation")
                    self.hold.assert_not_called()

    def test_refuse_foreign_manager_nonbaseline_or_copy_before_claim(self):
        for field, value in (("manager_peer",[679,0,0]), ("request",{"mode":"instrumented"}),
                             ("copy",{})):
            with self.subTest(field=field), patch.dict(self.ticket, {field:value}):
                self.seal()
                with self.assertRaises(ValueError), self.bind():
                    self.fail("out-of-scope observation")
                self.hold.assert_not_called()

    def test_substituted_observer_retires_without_yield_or_release(self):
        self.held.bind_static_tracer.return_value = SimpleNamespace(observer=object())
        with self.assertRaises(ValueError), self.bind():
            self.fail("foreign observer escaped")
        self.assertTrue(self.closed)
        self.held.refuse_node_exec.assert_called_once_with()
        self.held.release.assert_not_called()
