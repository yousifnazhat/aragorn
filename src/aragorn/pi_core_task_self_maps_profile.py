"""Host-only, opt-in projection over the signed held-read manager."""
from .pi_core_state_admission import _need
from .pi_core_task_linked_node_profile import _PREFIX, _one, _sha
from .pi_core_task_refusal_profile import project_refusal


_CAPTURE = "8fc661e89b38d36098a9f8800144cba5fec9b357a847e1103bf59e520e824ce7"
_POLICY = {
    _PREFIX + "self_maps.py": "d65b563ec02a83610bb8975a0ad8e9c339c62c011c9eb7453a684e6c2bd370a9",
    _PREFIX + "self_maps_verify.py": "7955a8c7ab9a095fc5c3996532623d12f56b053323acc2cd37c7020e0f0118d9",
}


def project_capture(raw):
    _need(_sha(raw) == _CAPTURE, "different held-read capture")
    anchor = "from .pi_core_task_refused_read import RefusedRead"
    raw = _one(raw, anchor, anchor + "\nfrom .pi_core_task_self_maps import SelfMaps")
    return _one(raw, "class _CaptureSession(RefusedRead, _CaptureBase):",
                "class _CaptureSession(SelfMaps, RefusedRead, _CaptureBase):")


def project_self_maps(projected, read, ref):
    """Use only the host-selected, signature-verified Git revision, never a guest selector."""
    from .pi_core_task_self_maps_verify import project_replay

    result = project_refusal(projected, read, ref)
    profile = _PREFIX + "capget_profile.py"
    capture = _PREFIX + "static_capture.py"
    entry = _PREFIX + "entry_replay.py"
    node = "src/aragorn/pi_core_node_source_observation_verify.py"
    pins = result[profile]
    for path, pin in _POLICY.items():
        result[path] = read(path)
        _need(_sha(result[path]) == pin, "unreviewed self-maps input")
        pins = _one(pins, "FILES = {", f'FILES = {{\n    "{path}": "sha256:{pin}",')
    result[node] = read(node)
    replay = _one(result[entry], "aragorn/static-task-entry-replay/self-capget-v1",
                  "aragorn/static-task-entry-replay/self-maps-v1")
    fields = '"verified_self_capget_calls","recorded_fresh_source_challenge"'
    replay = _one(replay, fields, fields + ',"verified_self_maps_calls","verified_self_maps_bytes"')
    for path, replacement in ((entry, replay), (capture, project_capture(result[capture])),
                              (node, project_replay(result[node]))):
        pins = _one(pins, _sha(result[path]), _sha(replacement))
        result[path] = replacement
    pins = _one(pins, "FILES = {", 'SELF_MAPS_SCHEMA = "aragorn/static-task-node-source-observation/v4"\nFILES = {')
    result[profile] = _one(pins, 'schema="aragorn/fixed-worker-held-read-profile/v1",diagnostic_commit=',
                           'schema="aragorn/fixed-worker-self-maps-profile/v1",observation=SELF_MAPS_SCHEMA,policy_commit=')
    return result
