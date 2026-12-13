"""Pytest fixtures.

The suite runs against a real S3 API over HTTP, never a botocore Stubber:

* ``S3_TEST_ENDPOINT`` set (CI, docker compose, a developer's MinIO) -> use it
* otherwise a local ``moto_server`` process is started on a free port

Tests that need server side enforcement that a mock does not implement
(presigned URL expiry returning 403, content-type/length policing on the PUT)
are marked ``minio`` and skip unless the endpoint answers MinIO's health probe.
The CI workflow runs them against the MinIO service container, which is where
they actually prove something.
"""

from __future__ import annotations

import logging
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterator

import boto3
import pytest
import requests
from botocore.config import Config
from botocore.exceptions import ClientError

TEST_BUCKET = "member-space-test"
TEST_KEY_ID = "test-key-id-not-a-secret"
TEST_SECRET = "test-secret-not-real"
TEST_REGION = "us-east-1"

ORG_A = "7f1c2b34-1111-4000-8000-000000000001"
ORG_B = "9a3d4c56-2222-4000-8000-000000000002"
SITE_A = "3c5e6f70-3333-4000-8000-000000000003"
SITE_B = "4d6e7f80-4444-4000-8000-000000000004"
USER_A = "5e7f8090-5555-4000-8000-000000000005"

# Short aliases used by the library level tests.
ORG = ORG_A
SITE = SITE_A


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def s3_client(endpoint: str, key_id: str = TEST_KEY_ID, secret: str = TEST_SECRET):
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=key_id,
        aws_secret_access_key=secret,
        region_name=TEST_REGION,
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            connect_timeout=3,
            read_timeout=10,
            retries={"max_attempts": 1},
        ),
    )


def wait_for_endpoint(endpoint: str, timeout: float = 60.0) -> None:
    deadline = time.time() + timeout
    last: Exception | None = None
    while time.time() < deadline:
        try:
            s3_client(endpoint).list_buckets()
            return
        except ClientError:
            # The server answered. It may not know the probe credentials
            # (MinIO rejects unknown keys with InvalidAccessKeyId), which still
            # proves the endpoint is up; the real credentials come from OSS_*.
            return
        except Exception as exc:  # noqa: BLE001 - polling
            last = exc
            time.sleep(0.4)
    raise RuntimeError(f"S3 endpoint {endpoint} did not answer in {timeout}s: {last}")


def http_session() -> requests.Session:
    session = requests.Session()
    # localhost must not go through a corporate/system proxy
    session.trust_env = False
    return session


def is_real_minio(endpoint: str) -> bool:
    try:
        response = http_session().get(endpoint.rstrip("/") + "/minio/health/live", timeout=2)
    except requests.RequestException:
        return False
    return response.status_code == 200





@pytest.fixture(scope="session")
def s3_endpoint() -> Iterator[str]:
    external = os.environ.get("S3_TEST_ENDPOINT", "").strip()
    if external:
        endpoint = external.rstrip("/")
        wait_for_endpoint(endpoint)
        yield endpoint
        return

    executable = shutil.which("moto_server")
    if executable is None:
        candidate = Path(sys.executable).parent / "Scripts" / "moto_server.exe"
        candidate_posix = Path(sys.executable).parent / "moto_server"
        executable = str(candidate if candidate.exists() else candidate_posix)
    if not Path(executable).exists() and shutil.which(executable) is None:
        pytest.skip("no S3 test endpoint and no moto_server available")

    port = free_port()
    process = subprocess.Popen(  # noqa: S603 - fixed argv, test helper
        [executable, "-H", "127.0.0.1", "-p", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    endpoint = f"http://127.0.0.1:{port}"
    try:
        wait_for_endpoint(endpoint)
        yield endpoint
    finally:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover - slow shutdown
            process.kill()


@pytest.fixture(scope="session")
def storage_env(s3_endpoint: str) -> Iterator[str]:
    """Export the OSS_* contract variables for the whole session.

    A value already present in the environment wins: CI points the suite at a
    MinIO container with real credentials, and those must not be overwritten by
    the throwaway pair used against moto.
    """

    values = {
        "OSS_ENDPOINT": s3_endpoint,
        "OSS_BUCKET": os.environ.get("OSS_BUCKET") or TEST_BUCKET,
        "OSS_REGION": os.environ.get("OSS_REGION") or TEST_REGION,
        "OSS_ACCESS_KEY_ID": os.environ.get("OSS_ACCESS_KEY_ID") or TEST_KEY_ID,
        "OSS_ACCESS_KEY_SECRET": os.environ.get("OSS_ACCESS_KEY_SECRET") or TEST_SECRET,
        "OSS_FORCE_PATH_STYLE": os.environ.get("OSS_FORCE_PATH_STYLE") or "true",
    }
    previous = {name: os.environ.get(name) for name in values}
    for name, value in values.items():
        os.environ[name] = value
    try:
        yield s3_endpoint
    finally:
        for name, old in previous.items():
            if old is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = old


@pytest.fixture(scope="session")
def settings(storage_env: str):
    from app.core.storage import StorageSettings

    return StorageSettings.from_env()


@pytest.fixture(scope="session")
def client(settings):
    """An S3 client using the same credentials the service under test will sign with.

    moto accepts any key pair; MinIO does not, so the credentials must come from
    the OSS_* contract rather than from the probe pair used during startup.
    """

    return s3_client(
        settings.endpoint,
        settings.credentials.access_key_id,
        settings.credentials.secret_access_key,
    )


@pytest.fixture(scope="session")
def bucket(client) -> str:
    try:
        client.create_bucket(Bucket=TEST_BUCKET)
    except client.exceptions.BucketAlreadyOwnedByYou:
        pass
    except Exception as exc:  # noqa: BLE001 - moto/MinIO disagree on the error code
        if "BucketAlreadyExists" not in str(exc) and "BucketAlreadyOwnedByYou" not in str(exc):
            raise
    return TEST_BUCKET


@pytest.fixture(scope="session")
def http() -> Iterator[requests.Session]:
    session = http_session()
    yield session
    session.close()


@pytest.fixture(scope="session")
def minio_only(s3_endpoint: str) -> str:
    """Gate the server-enforcement cases on a server that really enforces.

    CI points ``S3_TEST_ENDPOINT`` at the MinIO service container from
    ``docker-compose.test.yml``; that is the canonical target. A developer whose
    machine has no Docker may set ``S3_TEST_ALLOW_ANY_ENDPOINT=1`` to run the same
    cases against another real S3 implementation (the assertions are about SigV4
    and HTTP status codes, not about MinIO specifically). A mock cannot pass them.
    """

    if is_real_minio(s3_endpoint):
        return s3_endpoint
    if (os.environ.get("S3_TEST_ALLOW_ANY_ENDPOINT") or "").strip() in {"1", "true", "yes"}:
        return s3_endpoint
    pytest.skip("server-side presigned enforcement needs a real MinIO endpoint (S3_TEST_ENDPOINT)")


@pytest.fixture(scope="session")
def api_client(storage_env: str):
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as test_client:
        yield test_client
        app.state.storage_client = None


@pytest.fixture(scope="session")
def lenient_client(storage_env: str):
    """Same app, but an unhandled exception becomes the 500 envelope instead of a raise."""

    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def isolate_optional_features(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the optional pieces off unless a test opts in.

    Auditing is a deployment decision (``OSS_AUDIT_DSN``); a developer shell with
    it exported must not silently turn every unrelated test into a database test.
    """

    monkeypatch.delenv("OSS_AUDIT_DSN", raising=False)
    monkeypatch.delenv("OSS_AUDIT_FAIL_OPEN", raising=False)
    monkeypatch.delenv("APP_AUTH_MODE", raising=False)


@pytest.fixture(scope="session")
def headers_a() -> dict[str, str]:
    return {"X-Debug-User-Id": USER_A, "X-Debug-Org-Id": ORG_A, "X-Debug-Site-Id": SITE_A}


@pytest.fixture(scope="session")
def headers_b() -> dict[str, str]:
    return {"X-Debug-User-Id": USER_A, "X-Debug-Org-Id": ORG_B, "X-Debug-Site-Id": SITE_B}


@pytest.fixture(autouse=True)
def quiet_third_party_logging() -> None:
    """botocore logs canonical requests and signatures at DEBUG; keep them out of pytest output.

    The log-hygiene assertions are about *our* loggers; leaving botocore at DEBUG
    would drown them and would also make a plain ``grep Signature`` over the test
    output meaningless.
    """

    for name in ("botocore", "urllib3", "s3transfer", "moto"):
        logging.getLogger(name).setLevel(logging.WARNING)
