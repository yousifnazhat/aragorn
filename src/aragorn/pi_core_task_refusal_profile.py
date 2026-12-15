"""Signed diagnostic projection over the retained linked manager."""
import re

from .pi_core_state_admission import _need
from .pi_core_task_linked_node_profile import _PREFIX, _one, _sha


# Release ae6b39f: these are projected source hashes, not inputs from the guest.
_PREVIOUS = {
    "capget_profile": "0780c783dc0cd6adbeb4a1604299d5ce1daaae572a474dd53f4d80e87bdd9854",
    "entry_replay": "e927a8d057716d73417db9b3ef3fc814096fb9794887f42c2b7372234537329d",
    "installed_inventory": "5e59f933a3639346ac8d29e9f09478fa41dcca18dc325ac74c0429e746be028c",
    "owner_roles": "25cfdbdd97556b07298b44715aac90a8b01475c264ae665b23565d4ddc4ec077",
    "readonly_owner": "a49fa0df2965856020ad6e45f0f6536826585fdd1e08c5a9575b8d26823f2d3f",
}
_CAPTURE = "5d30356e3305f0ac2dcfc2a7c09cc151438156063dc030b11e260dc1c72dfe50"
_READER = "e95d5e962f8185c50bb309a43a8f467be6d3314228f465684f4e39ed202417c0"


def project_refusal(projected, read, ref):
    """Host checks signature and ancestry first; read only Git blobs at that exact ref."""
    _need(type(ref) is str and re.fullmatch("[0-9a-f]{40}", ref), "full diagnostic commit required")
    _need({path: _sha(raw) for path, raw in projected.items()} ==
          {_PREFIX + name + ".py": pin for name, pin in _PREVIOUS.items()}, "linked baseline changed")
    result = dict(projected)
    reader = _PREFIX + "refused_read.py"
    capture = _PREFIX + "static_capture.py"
    profile = _PREFIX + "capget_profile.py"
    source, template = read(reader), read(capture)
    _need(_sha(template) == _CAPTURE and _sha(source) == _READER, "different diagnostic sources")
    result[reader] = source
    anchor = "from .pi_core_task_tracer_lifetime import _StaticSession"
    module = _one(template, anchor, anchor + "\nfrom .pi_core_task_refused_read import RefusedRead")
    # The frozen class defines its own _refusal_raw. Putting the diagnostic
    # among its bases would dispatch to that v1 writer, losing the witness.
    module = _one(module, "class _CaptureSession(_StaticSession,", "class _CaptureBase(_StaticSession,")
    boundary = "def capture_static_entry("
    result[capture] = _one(module, boundary,
                           "class _CaptureSession(RefusedRead, _CaptureBase):\n    pass\n\n\n" + boundary)
    pins = _one(result[profile], _CAPTURE, _sha(result[capture]))
    pins = _one(pins, "FILES = {", f'FILES = {{\n    "{reader}": "sha256:{_READER}",')
    result[profile] = _one(pins, 'schema="aragorn/fixed-worker-linked-capget-profile/v1"',
                           f'schema="aragorn/fixed-worker-held-read-profile/v1",diagnostic_commit="{ref}"')
    return result
