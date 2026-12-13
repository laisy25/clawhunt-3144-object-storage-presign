# CI 证据 · 真 MinIO 容器（验收标准 2）

本文件记录 GitHub Actions 上的实际运行，不是本地模拟。

| 项 | 值 |
| --- | --- |
| workflow | `.github/workflows/ci.yml`（job：`pytest against a real MinIO container`） |
| run | https://github.com/laisy25/clawhunt-3144-object-storage-presign/actions/runs/49132590265 |
| 结论 | `success` |
| 被测提交 | `44aa5f963e1f5dbc89b2a4ba721eaa93f221f138` |
| 运行时间 | 2026-12-13T16:13Z（约 1 分 47 秒） |
| 容器 | `bitnamilegacy/minio:2025.7.23-debian-12-r5`，`docker compose -f docker-compose.test.yml up -d minio` |
| 服务端版本 | `MinIO Object Storage Server` / `Version: DEVELOPMENT.2025-07-23T15-54-02Z (go1.24.6 linux/amd64)`（见 `evidence/minio-banner.txt`） |
| 健康检查 | `minio is ready after 2 attempt(s)` |
| pytest 原始输出 | `evidence/pytest-minio-ci.txt`（CI 产物原样，未编辑） |
| 迁移原始输出 | `evidence/migrations-ci.txt`（CI 里跑的三步，全部 `rc=0`） |

## 关键日志行（取自上面那次 run）

```
minio is ready after 2 attempt(s)
INFO  [alembic.runtime.migration] Running upgrade  -> 0001_storage_audit, create storage_presign_audit
rc=0
======================== 334 passed in 66.72s (0:01:06) ========================
log scan clean: no Signature / X-Amz-Signature field
```

`334 passed` 里包含了在 mock 上无法证明的用例（`tests/test_minio_server_enforcement.py`，共 8 条）：

| 用例 | 证明什么 |
| --- | --- |
| `test_expired_presigned_url_returns_403` | 60 秒窗口内 200，等满窗口后 403（服务端判定过期，非签名错误） |
| `test_backdated_but_correctly_signed_link_is_403_expired` | 独立实现签出的"签名有效但时间窗已过"链接同样 403，同代码当前时间戳的对照链接 200 |
| `test_tampered_key_on_a_live_link_is_403` | 路径在签名覆盖范围内，替换 key 即失效 |
| `test_fresh_presigned_url_still_works` | 对照组：不是"一律 403" |
| `test_presigned_put_rejects_a_different_content_type` | `Content-Type` 确为签名头 |
| `test_presigned_put_with_the_signed_header_succeeds` | 按文档带头的同一张票可以成功 |
| `test_post_policy_rejects_a_body_above_max_bytes` | POST 策略的 `content-length-range` 在服务端硬拦 |
| `test_download_link_carries_content_disposition` | `response-content-disposition` 真的生效 |

## 说明

- 本地开发机没有 Docker，所以本地 `python -m pytest` 里这 8 条是 `skipped`（原因写在 `evidence/pytest-full.txt` 的 SUMMARY 里），在 CI 里全部 `passed`。
- CI 的 "Log hygiene" 步骤用 `grep` 扫 `evidence/pytest-minio-ci.txt`，命中即失败；本次通过。本地对同一份文件跑 `scripts/log_scan.py` 的结果见 `evidence/log-scan.txt`（`matches=0`）。
- 迁移在 CI 与本地各跑一遍（`evidence/migrations-ci.txt`、`evidence/migrations.txt`），都是 `upgrade → current → downgrade base → upgrade → current`，全部 `rc=0`。
