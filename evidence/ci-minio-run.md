# task 3144 - real MinIO container evidence

Everything below was produced by GitHub Actions on a stock `ubuntu-latest` runner,
not by a local mock:

- workflow: `.github/workflows/ci.yml` (job "pytest against a real MinIO container")
- final run (after the log field tightening): https://github.com/laisy25/clawhunt-3144-object-storage-presign/actions/runs/47581662246 — `success`, 1m45s, `162 passed, 1 warning in 65.69s`
- earlier run of the same test code: https://github.com/laisy25/clawhunt-3144-object-storage-presign/actions/runs/47580463945 — `success`, 1m48s
- commit under test: `fix(logging): keep the log contract at bucket/key/expires for both directions` (branch `main`)
- conclusion: **success**, job wall time 1m45s
- container: `bitnamilegacy/minio:2025.7.23-debian-12-r5`, started through
  `docker compose -f docker-compose.test.yml up -d minio`, health `Up (healthy)`
- server banner: `MinIO Object Storage Server` / `Version: DEVELOPMENT.2025-07-23T15-54-02Z (go1.24.6 linux/amd64)`

## pytest summary (whole suite against MinIO, no skips)

```
================== 162 passed, 1 warning in 65.69s (0:01:05) ===================
```

The 65 s comes from `tests/test_minio_server_enforcement.py::test_expired_presigned_url_returns_403`:
the link is created with the minimum allowed lifetime (60 s), used once while it
is still valid, then requested again after the window closed.

## Log hygiene step (acceptance criterion 3, on the CI log itself)

The workflow greps its own pytest output for `Signature` / `X-Amz-Signature` and
fails the job if either appears. Result on this run:

```
log scan clean: no Signature / X-Amz-Signature field
```

## What the MinIO-only cases proved

| case | result |
| --- | --- |
| expired presigned GET (60 s window, waited out) | 403 from MinIO, body reports the request expired |
| fresh presigned GET, same object, inside the window | 200 with the original bytes |
| presigned PUT with a different `Content-Type` than signed | 4xx (signature does not match) |
| POST policy with a body larger than `max_bytes` | 4xx `EntityTooLarge` |
| `response-content-disposition` on the download link | `attachment; filename*=UTF-8''...` returned by MinIO |

Local development host has no Docker, so the same six cases are `skipped` there
and `passed` here; `evidence/tests.txt` is the local run and shows the skip
reasons instead of pretending to pass.
