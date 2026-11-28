"""Installed source inventory for the single packaged fixed-task worker; no tracing or release."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os

from . import pi_core_source_inventory_prepare as install, pi_core_task_owner_roles as roles
from .oci_worker_protocol import canonical_digest, canonical_json
from .pi_core_state_admission import _need, _same


# Published in packaging/pi-core/task-guest-payload-v1.json. The guest cannot nominate its own pin.
PAYLOAD_SHA256 = "57284c68ac3785e694cbc06dde9b3c5449df7d552f6316e6d6474e4d296ce3dc"
_OS = "/var/lib/aragorn/pi-os"
_TASK = "/var/lib/aragorn/pi-task-runtime"
_VISIBLE = "/opt/aragorn/pi-runtime"


def _source_plan(raw):
    _need(type(raw) is bytes and 0 < len(raw) <= 1 << 20 and sha256(raw).hexdigest() == PAYLOAD_SHA256,
          "different fixed-task payload pin")
    files = {r["path"]: "sha256:"+r["sha256"] for r in json.loads(raw)["entries"] if r["type"] == "file"}
    base, node = roles.sources, install.node
    def task_pin(path):
        return files[_TASK + path.removeprefix(_VISIBLE)]
    def source_row(path):
        return dict(path=path, digest=task_pin(path))
    for path in (str(base.GATE_PATH), str(base.NODE_PATH), base.ENTRY_PATH):
        _same(task_pin(path), roles._WORKER_PINS[path][0], "task payload differs from the held code pins")
    return dict(schema=install.PLAN_SCHEMA,
                pins=dict(gate_digest=task_pin(str(base.GATE_PATH)), node_digest=task_pin(str(base.NODE_PATH)),
                          producer_digest=files[str(base.PRODUCER_PATH)], node_observer_digest=files[str(node.ORIGIN)]),
                sources=[source_row(base.ENTRY_PATH), source_row(_VISIBLE+"/pi-core/package.json")],
                required_sources=[base.ENTRY_PATH],
                loader_files=[dict(path=p.removeprefix(_OS), digest=files[p])
                              for p in sorted(files) if p.startswith(_OS+"/lib/")])


def _bind_files(prepared, bound_files, subject):
    """An identically hashed copy is not the object held at stopped-role admission."""
    code = {r["path"]: r for r in json.loads(prepared.preparation_raw)["code"] if r["view"] == "worker"}
    rows = json.loads(prepared.source_inventory_raw)["sources"]
    entry = roles.sources.ENTRY_PATH
    [entry_row] = [r for r in rows if r["path"] == entry]
    _need(entry_row["readonly_view"] is True, "entrypoint not read-only")
    for path,row in ((entry,entry_row), *((p,code[p]) for p in (str(roles.sources.GATE_PATH),str(roles.sources.NODE_PATH)))):
        held = bound_files[path]
        _same([row["digest"],row["identity"],roles.sources._file_identity(os.fstat(subject.files[path]))],
              [held["digest"],held["identity"],held["identity"]], "installed fixed-task object differs from original held file")


def prepare(intake, payload_raw):
    plan = _source_plan(payload_raw)
    bound = intake.receipt()
    subject = intake._subject
    flags = os.O_DIRECTORY | os.O_RDONLY
    with ExitStack() as fds:
        # RootDirectory is fixed by the pinned unit, not selected by a caller or worker.
        manager = roles.kernel._own(fds, "/", flags | os.O_NOFOLLOW)
        installed = manager
        for part in _OS.split("/")[1:]:
            install._directory(installed, readonly=False)
            installed = roles.kernel._own(fds, part, flags | os.O_NOFOLLOW, installed)
        def worker_root():
            return roles.kernel._magic(fds,subject._proc,"root",flags,subject._mount)
        worker = worker_root()
        prepared = install.prepare_pi_source_inventories(canonical_json(plan), expected_manifest_digest=canonical_digest(plan),
            worker_root_fd=worker, expected_worker_root_identity=install._directory(installed,readonly=False),
            observer_root_fd=manager, expected_observer_root_identity=install._directory(manager,readonly=False),
            deadline=intake._deadline)
        _bind_files(prepared,bound["files"],subject)
        _need(roles._same_file(worker,worker_root()), "worker root changed during fixed-task inventory")
        _same(bound,intake.receipt(),"fixed-task generation changed during installed inventory")
    return prepared
