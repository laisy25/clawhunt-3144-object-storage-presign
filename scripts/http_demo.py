"""End-to-end HTTP demo used to produce ``evidence/http-demo.txt``.

It talks to a running instance (``uvicorn app.main:app``) and to a real S3
endpoint through the tickets the API hands out, so it exercises the same path a
browser would. Nothing here is mocked:

* issue an upload ticket, PUT the bytes to it, download them back through a
  freshly signed link;
* show the refusal cases (cross org, out-of-range expiry, illegal key, 404/405/401);
* mint a *backdated* link with the independent SigV4 implementation to show the
  storage server answering 403 once the window closed.

Signed URLs are never printed: the demo redacts the query string, the same rule
the application follows when it logs. Run it with::

    python scripts/http_demo.py            # API on http://127.0.0.1:8000
"""

from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # allow ``python scripts/http_demo.py`` from the repo root
    sys.path.insert(0, str(ROOT))

from tests.sigv4_verify import presign_url  # noqa: E402  - independent implementation

BASE = (os.environ.get("DEMO_BASE_URL") or "http://127.0.0.1:8000").rstrip("/")
USER = "5e7f8090-5555-4000-8000-000000000005"
ORG_A = "7f1c2b34-1111-4000-8000-000000000001"
SITE_A = "3c5e6f70-3333-4000-8000-000000000003"
ORG_B = "9a3d4c56-2222-4000-8000-000000000002"
SITE_B = "4d6e7f80-4444-4000-8000-000000000004"

HEADERS_A = {"X-Debug-User-Id": USER, "X-Debug-Org-Id": ORG_A, "X-Debug-Site-Id": SITE_A}
HEADERS_B = {"X-Debug-User-Id": USER, "X-Debug-Org-Id": ORG_B, "X-Debug-Site-Id": SITE_B}
BODY = b"%PDF-1.4 fictional member space demo body"


def redact(url: str) -> str:
    """Show enough of a signed URL to be evidence, but never the signature."""

    head, _, _query = url.partition("?")
    return head + "?[query redacted, " + str(len(url)) + " chars]"


def line(label: str, response: requests.Response, extra: str = "") -> None:
    try:
        payload = response.json()
    except ValueError:
        payload = None
    code = ""
    if isinstance(payload, dict) and "error" in payload:
        code = " code=" + str(payload["error"].get("code"))
    elif isinstance(payload, dict) and "key" in payload:
        code = " key=" + str(payload["key"])
    request_id = response.headers.get("X-Request-ID", "")
    print(
        f"{label:<44} status={response.status_code}{code} request_id={request_id[:12]}{(' ' + extra) if extra else ''}"
    )


def main() -> int:
    session = requests.Session()
    session.trust_env = False
    print("# storage presign HTTP demo")
    print("# api:", BASE)
    print("# oss endpoint:", os.environ.get("OSS_ENDPOINT", "<unset>"))
    print("# object storage: real S3 server (this host has no Docker; CI uses MinIO)")
    print()

    health = session.get(BASE + "/healthz", timeout=10)
    line("GET /healthz", health)

    ticket = session.post(
        BASE + "/api/storage/upload-url",
        json={"business_prefix": "kb/sop", "content_type": "application/pdf", "max_bytes": 4096, "expires": 300},
        headers=HEADERS_A,
        timeout=10,
    )
    assert ticket.status_code == 200, ticket.text
    upload = ticket.json()
    line("POST /api/storage/upload-url", ticket, "audit_id=" + str(upload.get("audit_id")))
    print("    key            :", upload["key"])
    print("    expires_in     :", upload["expires_in"], " expires_at:", upload["expires_at"])
    print("    must-send hdrs :", upload["headers"])
    print("    put url        :", redact(upload["url"]))

    put = session.put(upload["url"], data=BODY, headers=upload["headers"], timeout=10)
    print(f"{'PUT <signed upload url>':<44} status={put.status_code} bytes={len(BODY)}")

    link = session.get(
        BASE + "/api/storage/download-url",
        params={"key": upload["key"], "filename": "SOP-2026.pdf"},
        headers=HEADERS_A,
        timeout=10,
    )
    line("GET /api/storage/download-url", link, "filename=SOP-2026.pdf")
    download = link.json()
    print("    get url        :", redact(download["url"]))

    fetched = session.get(download["url"], timeout=10)
    print(
        f"{'GET <signed download url>':<44} status={fetched.status_code} bytes={len(fetched.content)}"
        f" body_matches={fetched.content == BODY} disposition={fetched.headers.get('content-disposition', '')[:40]}"
    )

    print()
    foreign = ORG_B + "/" + SITE_B + "/kb/sop/2026/12/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.pdf"
    line(
        "GET download-url with another org key",
        session.get(BASE + "/api/storage/download-url", params={"key": foreign}, headers=HEADERS_A, timeout=10),
    )
    line(
        "GET download-url as the other org",
        session.get(
            BASE + "/api/storage/download-url", params={"key": upload["key"]}, headers=HEADERS_B, timeout=10
        ),
    )
    line(
        "POST upload-url with org_id in the body",
        session.post(
            BASE + "/api/storage/upload-url",
            json={"business_prefix": "kb", "content_type": "application/pdf", "org_id": ORG_B},
            headers=HEADERS_A,
            timeout=10,
        ),
    )

    print()
    for expires in (59, 3601, 99999999999999999999999999):
        line(
            "GET download-url expires=" + str(expires),
            session.get(
                BASE + "/api/storage/download-url",
                params={"key": upload["key"], "expires": expires},
                headers=HEADERS_A,
                timeout=10,
            ),
        )
    line(
        "GET download-url key=../../etc/passwd",
        session.get(
            BASE + "/api/storage/download-url", params={"key": "../../etc/passwd"}, headers=HEADERS_A, timeout=10
        ),
    )
    line(
        "GET download-url key=%00",
        session.get(BASE + "/api/storage/download-url?key=%00", headers=HEADERS_A, timeout=10),
    )
    line(
        "GET download-url with no identity headers",
        session.get(BASE + "/api/storage/download-url", params={"key": upload["key"]}, timeout=10),
    )
    line("GET /api/storage/nope", session.get(BASE + "/api/storage/nope", headers=HEADERS_A, timeout=10))
    line(
        "PUT /api/storage/download-url",
        session.put(BASE + "/api/storage/download-url", headers=HEADERS_A, timeout=10),
    )

    print()
    settings_endpoint = os.environ.get("OSS_ENDPOINT", "")
    access_key = os.environ.get("OSS_ACCESS_KEY_ID", "")
    secret_key = os.environ.get("OSS_ACCESS_KEY_SECRET", "")
    if settings_endpoint and access_key and secret_key:
        backdated = presign_url(
            settings_endpoint,
            os.environ.get("OSS_BUCKET", "member-space-test"),
            upload["key"],
            access_key_id=access_key,
            secret_key=secret_key,
            expires=60,
            amz_date=datetime.now(timezone.utc) - timedelta(seconds=180),
        )
        expired = session.get(backdated, timeout=10)
        detail = ""
        code_match = re.search(r"<Code>([^<]+)</Code>", expired.text)
        message_match = re.search(r"<Message>([^<]+)</Message>", expired.text)
        if code_match or message_match:
            detail = "Code=%s Message=%s" % (
                code_match.group(1) if code_match else "?",
                message_match.group(1) if message_match else "?",
            )
        print(f"{'GET <expired signed url> (backdated 180s)':<44} status={expired.status_code} {detail}")
    else:
        print("expired-link demonstration skipped: OSS_* not fully exported")

    print()
    print("# note: signed query strings were redacted above; the application never logs them either")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
