"""Reviewed launch overlay on the fixed task payload. These are not guest-discovered pins."""

PROFILE_DIGEST = "sha256:f27db89e0a93ffdbd8eccd70028a36571974f5a0615be2a6c07446a683ec5ac3"
WORKER_UNIT_DIGEST = "sha256:489bd124087947a192e01cc2ee2eb4bda55ce786d99cac35de7d45638f75a66c"
SERVICE_UNIT_DIGEST = "sha256:694a8e139a644f3890ee3b2b06ba3a62ef9a43ace9cd6a186f86ae4e2fa80168"
HELPERS = (
    ("/var/lib/aragorn/pi-task-runtime/observer/worker-credentials",
     "/opt/aragorn/pi-runtime/observer/worker-credentials",
     "sha256:4790a1caec8caf409dd101b2a86d9b12578e0c819a796d492dd7d70f45a1ae59"),
    ("/opt/aragorn/bin/service-credentials", "/opt/aragorn/bin/service-credentials",
     "sha256:b648018bf89c5c4ff29e10512ed96bbcaf843c355d797c0dadc9349b92fb39aa"),
)
