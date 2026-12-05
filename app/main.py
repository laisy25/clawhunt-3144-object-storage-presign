"""FastAPI application for the storage unit.

Run locally::

    uvicorn app.main:app --reload

The app only owns the two ``/api/storage`` endpoints; every domain router of the
member space platform is mounted by the integration server, not here.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.api.storage import router as storage_router
from app.core.storage import (
    InvalidExpiryError,
    InvalidObjectKey,
    InvalidUploadSize,
    StorageConfigError,
    StorageError,
    UnsupportedContentType,
)

logger = logging.getLogger("app")
logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")

app = FastAPI(
    title="Member Space · Object Storage API",
    version="1.0.0",
    description="Presigned upload/download links for the member space platform.",
)
app.include_router(storage_router)


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": {"code": code, "message": message}})


@app.exception_handler(InvalidExpiryError)
async def _expiry_handler(_: Request, exc: InvalidExpiryError) -> JSONResponse:
    return _error(422, "invalid_expires", str(exc))


@app.exception_handler(InvalidUploadSize)
async def _size_handler(_: Request, exc: InvalidUploadSize) -> JSONResponse:
    return _error(422, "invalid_max_bytes", str(exc))


@app.exception_handler(UnsupportedContentType)
async def _type_handler(_: Request, exc: UnsupportedContentType) -> JSONResponse:
    return _error(415, "unsupported_content_type", str(exc))


@app.exception_handler(InvalidObjectKey)
async def _key_handler(_: Request, exc: InvalidObjectKey) -> JSONResponse:
    return _error(400, "invalid_object_key", str(exc))


@app.exception_handler(StorageConfigError)
async def _config_handler(_: Request, exc: StorageConfigError) -> JSONResponse:
    logger.error("storage.config_error: %s", exc)
    return _error(503, "storage_not_configured", "object storage is not configured")


@app.exception_handler(StorageError)
async def _storage_handler(_: Request, exc: StorageError) -> JSONResponse:
    logger.error("storage.error: %s", exc)
    return _error(502, "storage_unavailable", "object storage is unavailable")


@app.get("/healthz", tags=["ops"])
def healthz() -> dict[str, str]:
    return {"status": "ok", "service": "storage-api"}
