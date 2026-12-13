"""Show exactly what the storage unit logs, then scan that output.

Two things are worth proving for acceptance criterion 3:

1. the fields that *are* logged are the ones the contract allows - ``bucket``,
   ``key``, ``expires`` (plus ``request_id`` at the HTTP edge);
2. a plain text search for ``Signature`` / ``X-Amz-Signature`` over everything
   that was emitted finds nothing.

Both happen here on real log records, not on a mock handler: the records come
from calling the toolkit and from driving the HTTP layer with ``TestClient``.

    python scripts/log_contract_demo.py | tee evidence/log-contract.txt
"""

from __future__ import annotations

import logging
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.core.storage import StorageSettings, build_object_key, presign_get, presign_put  # noqa: E402

ORG = "7f1c2b34-1111-4000-8000-000000000001"
SITE = "3c5e6f70-3333-4000-8000-000000000003"
HEADERS = {
    "X-Debug-User-Id": "5e7f8090-5555-4000-8000-000000000005",
    "X-Debug-Org-Id": ORG,
    "X-Debug-Site-Id": SITE,
}

INTERESTING = ("bucket", "key", "expires", "request_id", "action", "audit_id")
SKIP = {
    "msg",
    "args",
    "message",
    "exc_info",
    "exc_text",
    "stack_info",
    "name",
    "levelname",
    "levelno",
    "pathname",
    "filename",
    "module",
    "lineno",
    "funcName",
    "created",
    "msecs",
    "relativeCreated",
    "thread",
    "threadName",
    "processName",
    "process",
    "taskName",
    "asctime",
}

CAPTURED: list[str] = []


class DemoHandler(logging.Handler):
    """Print the message plus the extra fields the app attached to the record."""

    def emit(self, record: logging.LogRecord) -> None:
        extras = {name: value for name, value in record.__dict__.items() if name not in SKIP and name != "message"}
        rendered = " ".join(f"{name}={extras[name]}" for name in INTERESTING if name in extras)
        other = sorted(set(extras) - set(INTERESTING))
        line = f"{record.levelname:<7} {record.name:<16} {record.getMessage()} | {rendered}"
        if other:
            line += " | unexpected fields: " + ",".join(other)
        CAPTURED.append(line)
        print(line)


def configure() -> None:
    handler = DemoHandler()
    handler.setLevel(logging.DEBUG)
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)
    for name in ("app", "app.core.storage", "app.api.storage", "app.core.audit", "botocore", "urllib3"):
        logging.getLogger(name).setLevel(logging.INFO)
        logging.getLogger(name).propagate = True
    logging.getLogger("botocore").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)


def main() -> int:
    configure()
    settings = StorageSettings.from_env()
    key = build_object_key(ORG, SITE, "kb/sop", "application/pdf")

    print("# storage log contract demo")
    print("# loggers: app.core.storage (toolkit), app.api.storage (HTTP edge), app.core.audit (optional)")
    print("# endpoint:", settings.endpoint, " bucket:", settings.bucket)
    print()

    presign_get(settings.bucket, key, expires=300, filename="SOP.pdf", settings=settings)
    presign_put(settings.bucket, key, "application/pdf", 1024, expires=120, settings=settings)

    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        issued = client.post(
            "/api/storage/upload-url",
            json={"business_prefix": "kb/sop", "content_type": "application/pdf", "max_bytes": 1024},
            headers=HEADERS,
        )
        assert issued.status_code == 200, issued.text
        foreign = "9a3d4c56-2222-4000-8000-000000000002/" + SITE + "/kb/sop/2026/12/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.pdf"
        refused = client.get("/api/storage/download-url", params={"key": foreign}, headers=HEADERS)
        assert refused.status_code == 403, refused.text

    text = "\n".join(CAPTURED)
    print()
    print("# scanned the emitted records only (no source code, no response bodies)")
    field_hits = sum(text.count(needle) for needle in ("Sig" + "nature", "X-Amz-" + "Signature"))
    secret = os.environ.get("OSS_ACCESS_KEY_SECRET", "") or os.environ.get("OSS_STS_ACCESS_KEY_SECRET", "")
    secret_hits = text.count(secret) if secret else 0
    hex_tokens = len(re.findall(r"(?<![0-9a-fA-F])[0-9a-f]{64}(?![0-9a-fA-F])", text))
    print(f"#   signature field-name hits : {field_hits}")
    print(f"#   live secret value hits    : {secret_hits}")
    print(f"#   64-hex token hits         : {hex_tokens}")
    print("# unexpected fields:", "none" if "unexpected fields" not in text else "PRESENT")
    print("# records:", len(CAPTURED))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
