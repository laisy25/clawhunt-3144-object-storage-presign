"""Key construction and validation: the ``{org}/{site}/{prefix}/{yyyy}/{mm}/{uuid}.{ext}`` rule."""

from __future__ import annotations

import re
from datetime import datetime, timezone

import pytest

from app.core.storage.keys import (
    ALLOWED_CONTENT_TYPES,
    build_object_key,
    key_belongs_to_org,
    split_key,
    validate_object_key,
)

ORG = "7f1c2b34-1111-4000-8000-000000000001"
SITE = "3c5e6f70-3333-4000-8000-000000000003"
OTHER_ORG = "9a3d4c56-2222-4000-8000-000000000002"
OBJECT_ID = "0123456789abcdef0123456789abcdef"
OBJECT_UUID = "01234567-89ab-cdef-0123-456789abcdef"
FIXED_NOW = datetime(2026, 12, 5, 10, 30, tzinfo=timezone.utc)


def test_build_key_layout() -> None:
    key = build_object_key(ORG, SITE, "crm/contract", "application/pdf", now=FIXED_NOW, object_id=OBJECT_ID)
    assert key == f"{ORG}/{SITE}/crm/contract/2026/12/{OBJECT_UUID}.pdf"


@pytest.mark.parametrize(
    ("content_type", "extension"),
    [
        ("image/jpeg", "jpg"),
        ("image/png", "png"),
        ("application/pdf", "pdf"),
        ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
    ],
)
def test_extension_per_content_type(content_type: str, extension: str) -> None:
    key = build_object_key(ORG, SITE, "kb/sop", content_type, now=FIXED_NOW, object_id=OBJECT_ID)
    assert key.endswith("." + extension)
    assert split_key(key).content_type == content_type


def test_generated_object_id_is_a_uuid_when_not_supplied() -> None:
    key = build_object_key(ORG, SITE, "crm", "image/png", now=FIXED_NOW)
    name = key.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", name)


def test_uuid_object_id_object_is_accepted() -> None:
    import uuid

    key = build_object_key(ORG, SITE, "crm", "image/png", now=FIXED_NOW, object_id=uuid.UUID(OBJECT_UUID))
    assert key.endswith(OBJECT_UUID + ".png")


def test_month_is_zero_padded() -> None:
    key = build_object_key(ORG, SITE, "crm", "image/png", now=datetime(2026, 3, 9, tzinfo=timezone.utc))
    assert "/2026/03/" in key


@pytest.mark.parametrize(
    "prefix",
    ["../etc", "crm/../contract", "/absolute", "crm//contract", "", "   ", "CRM", "crm/", "a/b/c/d", "crm contract", "crm\\contract"],
)
def test_prefix_rejections(prefix: str) -> None:
    with pytest.raises(ValueError):
        build_object_key(ORG, SITE, prefix, "application/pdf", now=FIXED_NOW)


@pytest.mark.parametrize("bad_org", ["", "not-a-uuid", "7f1c2b34-1111-4000-8000", None, 123])
def test_org_must_be_a_uuid(bad_org: object) -> None:
    with pytest.raises(ValueError):
        build_object_key(bad_org, SITE, "crm", "application/pdf", now=FIXED_NOW)  # type: ignore[arg-type]


@pytest.mark.parametrize("content_type", ["text/html", "image/gif", "", None, "application/json"])
def test_prefix_and_type_rejections_raise_value_error(content_type: object) -> None:
    with pytest.raises(ValueError):
        build_object_key(ORG, SITE, "crm", content_type, now=FIXED_NOW)  # type: ignore[arg-type]


def test_validate_object_key_accepts_a_built_key() -> None:
    key = build_object_key(ORG, SITE, "crm/contract", "application/pdf", now=FIXED_NOW, object_id=OBJECT_ID)
    assert validate_object_key(key) == key


@pytest.mark.parametrize(
    "key",
    [
        "",
        "/etc/passwd",
        "org/../site/prefix/2026/12/" + OBJECT_UUID + ".pdf",
        ORG + "/" + SITE + "/../2026/12/" + OBJECT_UUID + ".pdf",
        ORG + "//" + SITE + "/crm/2026/12/" + OBJECT_UUID + ".pdf",
        ORG + "/" + SITE + "/crm/2026/13/" + OBJECT_UUID + ".pdf",
        ORG + "/" + SITE + "/crm/2026/12/not-a-uuid.pdf",
        ORG + "/" + SITE + "/crm/2026/12/" + OBJECT_UUID + ".exe",
        ORG + "/" + SITE + "/crm/2026/12/" + OBJECT_UUID,
        ORG + "/crm/2026/12/" + OBJECT_UUID + ".pdf",
        ORG + "/" + SITE + "/crm\\x/2026/12/" + OBJECT_UUID + ".pdf",
        ORG + "/" + SITE + "/crm/2026/12/" + OBJECT_UUID + ".pdf?x=1",
        ORG + "/" + SITE + "/crm/2026/12/" + OBJECT_UUID + ".pdf#frag",
        "x" * 600,
    ],
)
def test_validate_object_key_rejections(key: str) -> None:
    with pytest.raises(ValueError):
        validate_object_key(key)


def test_split_key_returns_parts() -> None:
    key = build_object_key(ORG, SITE, "crm/contract", "image/png", now=FIXED_NOW, object_id=OBJECT_ID)
    parts = split_key(key)
    assert parts.org_id == ORG
    assert parts.site_id == SITE
    assert parts.business_prefix == "crm/contract"
    assert parts.year == "2026"
    assert parts.month == "12"
    assert parts.object_id == OBJECT_UUID
    assert parts.ext == "png"


def test_key_belongs_to_org() -> None:
    key = build_object_key(ORG, SITE, "crm", "application/pdf", now=FIXED_NOW, object_id=OBJECT_ID)
    assert key_belongs_to_org(key, ORG) is True
    assert key_belongs_to_org(key, OTHER_ORG) is False


def test_org_prefix_trap_is_not_a_match() -> None:
    """``ORG + '2'`` shares a string prefix but is a different organisation."""

    key = build_object_key(ORG, SITE, "crm", "application/pdf", now=FIXED_NOW, object_id=OBJECT_ID)
    assert key_belongs_to_org(key, ORG.replace("1", "2")) is False


def test_invalid_key_never_belongs_to_an_org() -> None:
    assert key_belongs_to_org("../" + ORG + "/x", ORG) is False


def test_allowed_content_types_cover_the_spec() -> None:
    assert set(ALLOWED_CONTENT_TYPES) == {
        "image/jpeg",
        "image/png",
        "application/pdf",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    }
