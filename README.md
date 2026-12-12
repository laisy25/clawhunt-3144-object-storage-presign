# 会员空间平台 · 对象存储限时签名链接工具库与上传下载接口

S2-INFRA-007。交付一个只依赖环境变量的 S3 兼容签名工具（`app/core/storage/`），以及两个接口
（`POST /api/storage/upload-url`、`GET /api/storage/download-url`）。全部数据为虚构样例，不含任何真实
企业或个人信息，也不出现客户名称。

## 1. 目录

```
app/core/storage/
  config.py     环境变量 -> StorageSettings / StorageCredentials（STS 优先，缺项即报错）
  keys.py       build_object_key() / validate_object_key() / key_belongs_to_org()
  presign.py    presign_get() / presign_put()、有效期与内容类型校验、日志埋点
  redaction.py  签名材料脱敏（URL 参数、请求头、logging.Filter）
  errors.py     校验异常（全部继承 ValueError，便于调用方按契约捕获）
app/api/
  deps.py       get_current_user()：S2-IAM 对接点（当前为 Header 桩）
  storage.py    /api/storage/upload-url、/api/storage/download-url
app/main.py     FastAPI 应用 + 异常到 HTTP 状态的映射
tests/          pytest（真实 HTTP 上的 S3 服务，CI 中为 MinIO 容器）
docker-compose.test.yml   MinIO + pytest 两个服务
.github/workflows/ci.yml  GitHub Actions：起 MinIO 容器、跑全套测试、扫日志
evidence/       本地与 CI 运行记录
```

## 2. 环境变量（全部从环境读取，代码无硬编码凭证）

| 变量 | 必填 | 说明 |
| --- | --- | --- |
| `OSS_ENDPOINT` | 是 | S3 兼容 Endpoint，含协议，例如 `https://oss.example.internal` |
| `OSS_BUCKET` | 接口层必填 | 默认桶名；接口可用 `bucket` 参数覆盖 |
| `OSS_REGION` | 否 | 签名 Region，默认 `us-east-1` |
| `OSS_ACCESS_KEY_ID` | 二选一 | 长期 AccessKey |
| `OSS_ACCESS_KEY_SECRET` | 二选一 | 长期 Secret |
| `OSS_STS_ACCESS_KEY_ID` | 二选一 | 临时凭证 AccessKey（三项齐全时优先于长期凭证） |
| `OSS_STS_ACCESS_KEY_SECRET` | 二选一 | 临时凭证 Secret |
| `OSS_STS_SESSION_TOKEN` | 二选一 | 临时凭证 Token |
| `OSS_FORCE_PATH_STYLE` | 否 | 默认 `true`；专有云/MinIO 必须 true |
| `OSS_CONNECT_TIMEOUT` | 否 | 连接超时秒，默认 3 |
| `OSS_READ_TIMEOUT` | 否 | 读超时秒，默认 5 |
| `S3_TEST_ENDPOINT` | 仅测试 | 测试专用：指向已启动的 S3/MinIO 端点，设置后 pytest 不再拉起 moto，直接打该端点（CI 指向 `http://127.0.0.1:9000`） |

临时凭证三项只配一半会直接抛 `StorageConfigError`（`503 storage_not_configured`），避免"静默回落到
长期凭证"这种线上最典型的 403 成因。`StorageCredentials` 的 `repr` 关闭了凭证字段，`as_log_fields()`
只输出掩码后的 key 尾四位。

## 3. 函数契约

```python
presign_get(bucket, key, expires=300, filename=None) -> PresignedUrl
presign_put(bucket, key, content_type, max_bytes, expires=300) -> PresignedUpload
build_object_key(org_id, site_id, business_prefix, content_type, *, now=None, object_id=None) -> str
```

* **有效期**：只允许 `60 <= expires <= 3600`，越界、`None`、`bool`、字符串、非整数浮点一律
  `ValueError`（`InvalidExpiryError`）。接口层先用 pydantic 的 `ge=60, le=3600` 挡一次，库函数再挡一次，
  两道都不会把越界值送进签名器。
* **内容类型白名单**：`image/jpeg`、`image/png`、`application/pdf`、
  `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`。大小写与 `; charset=` 会被规范化，
  因为签名头必须逐字节一致，客户端多带一个参数就会让 PUT 变成 `SignatureDoesNotMatch`。
* **key 规则**：`{org_id}/{site_id}/{业务前缀}/{yyyy}/{mm}/{uuid}.{ext}`，业务前缀 1–3 段、每段
  `[a-z0-9][a-z0-9_-]{0,31}`；`../`、绝对路径、`\\`、空段、控制字符、`?`/`#`、超过 512 字符一律
  `InvalidObjectKey`（`ValueError` 子类）。下载侧用同一个校验器，所以签名链接永远不会指向桶里任意对象。
* **下载链接**带 `response-content-disposition`：`attachment; filename="ascii"; filename*=UTF-8''…`。
  文件名先取 basename、去控制字符与引号，再按 RFC 5987 编码，避免通过文件名注入响应头。
* **上传**：返回预签名 `PUT`（`Content-Type` 作为签名头，必须原样回传）以及同一 key 的 POST 策略
  （`content-length-range = 1..max_bytes`）。只有 POST 策略能让存储服务端硬性拒绝超限对象，`max_bytes`
  因此有两个落点：接口参数与策略条件。

## 4. 接口

```bash
# 上传（响应里的 headers 必须原样带上，否则签名不匹配）
curl -X POST http://127.0.0.1:8000/api/storage/upload-url \
  -H 'X-Debug-User-Id: 5e7f8090-5555-4000-8000-000000000005' \
  -H 'X-Debug-Org-Id: 7f1c2b34-1111-4000-8000-000000000001' \
  -H 'X-Debug-Site-Id: 3c5e6f70-3333-4000-8000-000000000003' \
  -H 'Content-Type: application/json' \
  -d '{"business_prefix":"crm/contract","content_type":"application/pdf","max_bytes":5242880,"expires":300}'

# 下载（key 前缀必须是当前 org）
curl 'http://127.0.0.1:8000/api/storage/download-url?key=<key>&expires=300&filename=合同.pdf' -H '...'
```

| 场景 | 状态码 | `detail.code` |
| --- | --- | --- |
| 缺身份头 / 非 UUID | 401 | `unauthenticated` |
| key 非法（`../`、绝对路径、空段、非法扩展名） | 400 | `invalid_object_key` |
| key 前缀不是当前 `org_id` | 403 | `org_scope_violation` |
| 对象不存在 | 404 | `object_not_found` |
| 内容类型不在白名单 | 415 | `unsupported_content_type` |
| 有效期越界 / `max_bytes` 越界 | 422 | `invalid_expires` / `invalid_max_bytes` |
| 环境变量缺失或临时凭证只配一半 | 503 | `storage_not_configured` |
| 存储服务不可达 | 502 | `storage_unavailable` |

跨组织一律 403 而不是 404：对象可能真的存在，我们只是拒绝为它签名；拒绝告警只记 `key`，而 key 的第一段
就是所属 `org_id`，审计时看 key 即可对齐 S2-IAM 的数据范围，不再额外记录身份字段。

## 5. S2-IAM 对接点

`app/api/deps.py` 的 `get_current_user()` 是唯一知道"调用者是谁"的地方，当前读
`X-Debug-User-Id` / `X-Debug-Org-Id` / `X-Debug-Site-Id`（可选 `X-Debug-Roles`）。接入 S2-IAM 时只替换
这一个函数：

```python
claims = await iam.introspect(request.headers["authorization"])
return CurrentUser(user_id=claims.sub, org_id=claims.org_id, site_id=claims.site_id, roles=claims.roles)
```

`org_id` 只来自这个依赖，请求体里带 `org_id` 不生效（有用例 `test_key_is_inside_the_caller_org_not_the_client_claim`
固定这一行为）。成员端小程序、管理驾驶舱复用同一依赖即可，无需改 storage 层。

## 6. 运行与测试

```bash
pip install -r requirements.txt -r requirements-test.txt
python -m pytest                # 本地：自动拉起 moto S3 服务（真实 HTTP，非 Stubber）
uvicorn app.main:app --reload   # 起接口
```

用容器里的 MinIO 跑（与 CI 同一套）：

```bash
docker compose -f docker-compose.test.yml up -d minio
export OSS_ENDPOINT=http://127.0.0.1:9000 OSS_BUCKET=member-space-test \
       OSS_ACCESS_KEY_ID=minioadmin OSS_ACCESS_KEY_SECRET=minioadmin \
       OSS_REGION=us-east-1 OSS_FORCE_PATH_STYLE=true S3_TEST_ENDPOINT=http://127.0.0.1:9000
python -m pytest
```

`S3_TEST_ENDPOINT` 一旦设置，测试不再起 moto，直接打该 Endpoint；标记 `minio` 的用例只在端点通过
`/minio/health/live` 探活时运行。原因写在 `tests/test_minio_server_enforcement.py` 顶部：mock 的 S3 不校验预签名
有效期，也不校验 POST 策略的大小条件，这三条只有真 MinIO 能证明。CI（`.github/workflows/ci.yml`）
用 `docker compose` 起 MinIO 后跑全套，本地跑出的 `skipped` 在 CI 里都是 `passed`。

镜像用 `bitnamilegacy/minio:2025.7.23-debian-12-r5`：上游 `minio/minio` 的 Docker Hub 仓库与
`dl.min.io` 的社区二进制在 2025 年已下架（拉取报 `repository does not exist`），Bitnami 这个 tag 里
仍是官方 MinIO 服务端二进制；CI 把 `docker compose logs` 的启动横幅写进 `evidence/minio-banner.txt`，
可核对 `MinIO Object Storage Server` 字样与版本。

## 7. 日志与脱敏

签名链接本身就是凭证，所以工具库的日志字段严格固定为 `bucket`、`key`、`expires`——上传与下载两个方向一致，
不记 `max_bytes`、`content_type`，更不记 URL。跨 org 拒绝的告警也只带 `key`：key 的第一段就是所属 org，
审计时看 key 即可对齐双方，不需要额外字段。第二道防线是 `redaction.install_log_redaction()`：给
`app.core.storage` 与 `app.api.storage` 两个 logger 装上 `RedactingFilter`，把 `X-Amz-Signature=…`、
`X-Amz-Credential=…`、`X-Amz-Security-Token=…` 整段（连字段名一起）替换为 `[redacted]`。
验收要求"日志里搜不到 `Signature` / `X-Amz-Signature` 字段"，所以过滤器是删掉整段而不是掩码数值——只掩码
数值的话字段名仍在，文本搜索仍会命中。CI 里有一条独立步骤对 pytest 输出做同样的文本扫描。

## 8. 验收对照

`evidence/` 里是本单的运行记录：

| 文件 | 内容 |
| --- | --- |
| `evidence/tests.txt` | 本地 `python -m pytest` 全量输出（157 passed / 5 skipped，跳过项为需要真 MinIO 的用例） |
| `evidence/log-scan.txt` | 对测试日志与日志转写做 `Signature` / `X-Amz-Signature` 文本扫描，命中 0 |
| `evidence/log-transcript.txt` | 一次上传+下载+越权请求中两条 storage logger 的全部字段 |
| `evidence/ci-minio-run.md` | GitHub Actions 运行链接、MinIO 容器版本、162 passed 汇总 |
| `evidence/minio-banner.txt` | 从 CI 容器日志抓取的 MinIO 启动横幅 |

| 验收 | 用例 |
| --- | --- |
| 有效期越界 | `tests/test_presign_get.py::test_expires_out_of_range_raises_value_error`、`tests/test_api_upload_url.py::test_expiry_window_is_enforced_at_the_edge` |
| 非法 key | `tests/test_keys.py::test_validate_object_key_rejections`、`tests/test_api_download_url.py::test_invalid_keys_are_rejected` |
| 非白名单类型 | `tests/test_presign_put.py::test_content_type_allow_list`、`tests/test_api_upload_url.py::test_unsupported_content_type` |
| 跨 org 访问 | `tests/test_api_download_url.py::test_other_org_key_is_forbidden`、`tests/test_api_upload_url.py::test_reupload_to_a_foreign_key_is_forbidden` |
| 过期链接 403（MinIO） | `tests/test_minio_server_enforcement.py::test_expired_presigned_url_returns_403` |
| 日志无签名 | `tests/test_log_redaction.py::test_api_logs_are_free_of_signature_material` |
| 环境变量齐全、无硬编码凭证 | `tests/test_config_env.py::test_no_hardcoded_credentials_in_package`、`tests/test_config_env.py::test_readme_documents_every_environment_variable` |

## 9. 边界

* 本单只做签名工具与两个接口，不建表、不起迁移；成员、商机等业务表由相邻工单负责，本仓库不含
  SQLAlchemy/Alembic 内容，因此也不依赖 PostgreSQL。
* 未做下载次数限流与审计落库（相邻工单"审计导出"负责）；`presign_get` 的返回结构已带 `expires_at`，
  便于上游落审计。
* 上传完不回写业务表，也不做病毒扫描/内容嗅探：`Content-Type` 靠签名头固定，业务侧仍应在读取时按扩展名
  二次校验。
