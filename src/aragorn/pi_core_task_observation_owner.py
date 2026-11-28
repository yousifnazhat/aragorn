"""Manager-side entry for the released, baseline fixed-task observation.

The caller holds the task namespace and sealed input descriptors for this entire
scope. There is no worker-selected PID, path, pin, command or alternate service.
This binds the observer only; it does not grant a task, trace a read or attest health.
"""
from contextlib import contextmanager
from hashlib import sha256
import os

from . import pi_core_task_owner as owner
from .pi_core_coordinator_entry import _Inputs
from .pi_core_state_admission import _need, _pin
from .pi_core_task_installed_inventory import PAYLOAD_SHA256


TICKET = owner.RELEASE.with_name("fixed-task-ticket.json")
NOMINATION = owner.RELEASE.with_name("fixed-task-guest.json")


@contextmanager
def hold_released_static_observer(*, inputs, release_pin, publish, payload_raw):
    """Join the pinned payload to both stopped roles, then yield their owner and original observer."""
    _need(type(inputs) is _Inputs and callable(publish), "protected task manager inputs required")
    _need(os.geteuid() == os.getegid() == 0, "protected task manager required")
    # Reject a wrong manifest before the durable claim, not after touching either role.
    _need(type(payload_raw) is bytes and 0 < len(payload_raw) <= 1 << 20
          and sha256(payload_raw).hexdigest() == PAYLOAD_SHA256, "different fixed-task payload pin")
    release = inputs.read(owner.RELEASE, _pin(release_pin), 4096)
    ticket = inputs.read(TICKET, _pin(release["ticket_digest"]), 16384)
    _need(ticket.get("manager_peer") == [os.getpid(), 0, 0] and
          type(ticket.get("request")) is dict and ticket["request"].get("mode") == "baseline"
          and "copy" not in ticket, "baseline non-copy ticket for this manager required")
    nomination = inputs.read(NOMINATION, _pin(ticket["environment_digest"]), 16384)
    inputs.guard()
    # The existing owner verifies the full release, ticket, fresh stopped service/worker
    # generations, time window and durable slot, keeping their descriptors open.
    with owner.hold_task_owner(inputs=inputs, release_pin=release_pin, ticket=ticket,
                               nomination=nomination, publish=publish) as held:
        try:
            intake = held.source_binding
            original = intake.observer
            intake.prepare_installed_inventory(payload_raw)
            session = held.bind_static_tracer()
            _need(session.observer is original and intake.observer is original,
                  "fixed task tracer not bound to original observer")
            inputs.guard()
        except BaseException:
            held.refuse_node_exec()
            raise
        yield held, original
