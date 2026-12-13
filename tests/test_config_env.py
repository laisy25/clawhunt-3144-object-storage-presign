"""Configuration is environment-only and never carries a hard coded secret."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.core.storage.config import (
    SECRET_ENV_NAMES,
    StorageSettings,
    mask_value,
)
from app.core.storage.errors import StorageConfigError

APP_ROOT = Path(__file__).resolve().parents[1] / "app"
README = Path(__file__).resolve().parents[1] / "README.md"


def _env(**overrides: str) -> dict[str, str]:
    base = {
        "OSS_ENDPOINT": "https://oss.example.internal",
        "OSS_BUCKET": "member-space",
        "OSS_REGION": "cn-hangzhou",
        "OSS_ACCESS_KEY_ID": "static-id",
        "OSS_ACCESS_KEY_SECRET": "static-secret",
    }
    base.update(overrides)
    return {name: value for name, value in base.items() if value != ""}


def test_missing_endpoint_is_a_config_error() -> None:
    with pytest.raises(StorageConfigError):
        StorageSettings.from_env(_env(OSS_ENDPOINT=""))


def test_endpoint_must_be_http_url() -> None:
    with pytest.raises(StorageConfigError):
        StorageSettings.from_env(_env(OSS_ENDPOINT="oss.example.internal"))


def test_static_credentials_are_used() -> None:
    settings = StorageSettings.from_env(_env())
    assert settings.credentials.source == "static"
    assert settings.credentials.access_key_id == "static-id"
    assert settings.credentials.session_token is None
    assert settings.region == "cn-hangzhou"
    assert settings.force_path_style is True


def test_sts_credentials_take_precedence() -> None:
    settings = StorageSettings.from_env(
        _env(
            OSS_STS_ACCESS_KEY_ID="sts-id",
            OSS_STS_ACCESS_KEY_SECRET="sts-secret",
            OSS_STS_SESSION_TOKEN="sts-token",
        )
    )
    assert settings.credentials.source == "sts"
    assert settings.credentials.access_key_id == "sts-id"
    assert settings.credentials.session_token == "sts-token"


def test_partial_sts_triple_is_rejected() -> None:
    with pytest.raises(StorageConfigError):
        StorageSettings.from_env(
            _env(OSS_STS_ACCESS_KEY_ID="sts-id", OSS_STS_ACCESS_KEY_SECRET="sts-secret")
        )


def test_missing_static_credentials_is_rejected() -> None:
    with pytest.raises(StorageConfigError):
        StorageSettings.from_env(_env(OSS_ACCESS_KEY_SECRET=""))


def test_boolean_and_timeout_parsing() -> None:
    settings = StorageSettings.from_env(
        _env(OSS_FORCE_PATH_STYLE="false", OSS_CONNECT_TIMEOUT="1.5", OSS_READ_TIMEOUT="2")
    )
    assert settings.force_path_style is False
    assert settings.connect_timeout == 1.5
    assert settings.read_timeout == 2.0
    with pytest.raises(StorageConfigError):
        StorageSettings.from_env(_env(OSS_FORCE_PATH_STYLE="maybe"))


def test_secret_never_appears_in_repr_or_log_fields() -> None:
    settings = StorageSettings.from_env(_env())
    fields = settings.as_log_fields()
    rendered = repr(settings) + repr(fields) + str(fields)
    assert "static-secret" not in rendered
    assert "static-id" not in rendered
    assert fields["credentials"]["has_session_token"] == "no"


def test_mask_value_keeps_only_the_tail() -> None:
    assert mask_value("abcdefgh") == "****efgh"
    assert mask_value("") == "<empty>"


def test_no_hardcoded_credentials_in_package() -> None:
    """A literal that looks like a cloud key must not exist in the source tree."""

    offenders: list[str] = []
    patterns = (
        re.compile(r"(AKIA|ASIA|LTAI)[0-9A-Za-z]{12,}"),
        re.compile(r"(?i)(secret|password|passwd|token)\s*=\s*[\"'][A-Za-z0-9/+=]{16,}[\"']"),
    )
    for path in APP_ROOT.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for pattern in patterns:
            for match in pattern.finditer(text):
                offenders.append(f"{path.name}: {match.group(0)[:24]}")
    assert offenders == []


def test_every_secret_is_read_from_the_environment() -> None:
    text = "\n".join(path.read_text(encoding="utf-8") for path in APP_ROOT.rglob("*.py"))
    for name in SECRET_ENV_NAMES:
        assert name in text, name
    assert "os.environ" in text


def test_readme_documents_every_environment_variable() -> None:
    """AC #4: the README lists *all* of them - the check is derived from the code.

    Every ``OSS_*`` / ``APP_*`` name that appears as a string literal in the
    package must be documented in the README. A new variable cannot be added
    without documenting it, and the list cannot rot into a hand maintained copy.
    """

    readme = README.read_text(encoding="utf-8")
    declared = set(re.findall(r"`((?:OSS|APP)_[A-Z0-9_]+)`", readme))

    used: set[str] = set()
    for path in APP_ROOT.rglob("*.py"):
        # a literal that ends with '_' is a name *prefix* in an error message, not a variable
        used.update(
            re.findall(r"[\"']((?:OSS|APP)_[A-Z0-9_]*[A-Z0-9])[\"']", path.read_text(encoding="utf-8"))
        )

    assert used, "no environment variable names found - the scan is broken"
    assert used <= declared, sorted(used - declared)

    # the test-only variables are documented too, so a reviewer can reproduce CI
    assert "`S3_TEST_ENDPOINT`" in readme
    for name in (
        "OSS_ENDPOINT",
        "OSS_BUCKET",
        "OSS_REGION",
        "OSS_ACCESS_KEY_ID",
        "OSS_ACCESS_KEY_SECRET",
        "OSS_STS_ACCESS_KEY_ID",
        "OSS_STS_ACCESS_KEY_SECRET",
        "OSS_STS_SESSION_TOKEN",
        "OSS_PRESIGN_MAX_EXPIRES",
        "OSS_FORCE_PATH_STYLE",
        "OSS_CONNECT_TIMEOUT",
        "OSS_READ_TIMEOUT",
        "OSS_AUDIT_DSN",
        "OSS_AUDIT_FAIL_OPEN",
        "APP_AUTH_MODE",
    ):
        assert name in declared, name


def test_presign_ceiling_can_only_be_lowered() -> None:
    """A deployment may tighten ``expires`` but can never widen it past 3600."""

    assert StorageSettings.from_env(_env()).presign_max_expires == 3600
    assert StorageSettings.from_env(_env(OSS_PRESIGN_MAX_EXPIRES="120")).presign_max_expires == 120
    for hostile in ("0", "59", "3601", "999999", "-1", "abc", "60.5"):
        with pytest.raises(StorageConfigError):
            StorageSettings.from_env(_env(OSS_PRESIGN_MAX_EXPIRES=hostile))
