# 会员空间平台 · 对象存储限时签名链接工具库与上传下载接口

S2-INFRA-007。交付一个只依赖环境变量的 S3 兼容签名工具（`app/core/storage/`），两个接口
（`POST /api/storage/upload-url`、`GET /api/storage/download-url`），以及一张可选的签发审计表
（Alembic 迁移）。全部数据为虚构样例，不含任何真实企业或个人信息，也不出现客户名称。

## 1. 目录

```
app/core/storage/
  config.py     环境变量 -> StorageSettings / StorageCredentials（STS 优先，缺项即报错；可下调签名封顶）
  keys.py       build_object_key() / validate_object_key() / key_belongs_to_org()
  presign.py    presign_get() / presign_put()、有效期与内容类型校验、签名封顶、日志埋点
  redaction.py  签名材料脱敏（URL 参数、请求头、logging.Filter）
  errors.py     校验异常（全部继承 ValueError，便于调用方按契约捕获）
app/core/
  db.py         可选审计库的 engine / session（DSN 只来自环境变量）
  models.py     storage_presign_audit（平台列约定：UUID/org_id/site_id/created_at/软删）
  audit.py      record_issue()：签发前显式 commit，默认 fail closed
app/api/
  deps.py       get_current_user()：S2-IAM 对接点（stub / iam 两种模式，未知模式 fail closed）
  storage.py    /api/storage/upload-url、/api/storage/download-url
app/main.py     FastAPI 应用：统一 JSON 信封、请求关联 id、异常到状态码的映射
migrations/     Alembic：0001_storage_audit（create / drop 成对，SQLite 与 PostgreSQL 16 均可）
tests/          pytest；真实 HTTP 上的 S3 服务，CI 中为 MinIO 容器
  sigv4_verify.py   独立实现的 SigV4（只用 hashlib/hmac，不 import botocore）
docker-compose.test.yml   MinIO + pytest 两个服务
.github/workflows/ci.yml  GitHub Actions：起 MinIO、跑迁移三步、跑全套测试、扫日志
evidence/       本地与 CI 的真实运行记录
```

## 2. 环境变量（全部从环境读取，代码无硬编码凭证）

| 变量 | 必填 | 说明 |
| --- | --- | --- |
| `OSS_ENDPOINT` | 是 | S3 兼容 Endpoint，含协议，例如 `https://oss.example.internal` |
| `OSS_BUCKET` | 接口层必填 | 默认桶名；接口可用 `bucket` 参数覆盖（覆盖值也要过桶名校验） |
| `OSS_REGION` | 否 | 签名 Region，默认 `us-east-1` |
| `OSS_ACCESS_KEY_ID` | 二选一 | 长期 AccessKey |
| `OSS_ACCESS_KEY_SECRET` | 二选一 | 长期 Secret |
| `OSS_STS_ACCESS_KEY_ID` | 二选一 | 临时凭证 AccessKey（三项齐全时优先于长期凭证） |
| `OSS_STS_ACCESS_KEY_SECRET` | 二选一 | 临时凭证 Secret |
| `OSS_STS_SESSION_TOKEN` | 二选一 | 临时凭证 Token |
| `OSS_PRESIGN_MAX_EXPIRES` | 否 | 签名有效期封顶（60–3600，默认 3600）。**只能调低**，配 3601 直接报错 |
| `OSS_FORCE_PATH_STYLE` | 否 | 默认 `true`；专有云/MinIO 必须 true |
| `OSS_CONNECT_TIMEOUT` | 否 | 连接超时秒，默认 3 |
| `OSS_READ_TIMEOUT` | 否 | 读超时秒，默认 5 |
| `OSS_AUDIT_DSN` | 否 | 审计库 DSN（PG16 或 SQLite）。不设=不落库，工具库退化为纯库 |
| `OSS_AUDIT_FAIL_OPEN` | 否 | 默认 `false`（fail closed）：审计写不进去就拒发链接；`true` 才降级为放行 |
| `APP_AUTH_MODE` | 否 | `stub`（默认，Header 桩）/ `iam`（未接 S2-IAM 时 503）；其他值一律 fail closed |
| `S3_TEST_ENDPOINT` | 仅测试 | 指向已启动的 S3/MinIO；设置后 pytest 不再拉起 moto，直接打该端点 |
| `S3_TEST_ALLOW_ANY_ENDPOINT` | 仅测试 | 无 Docker 的开发机上，允许把 `minio` 标记用例跑在另一套真实 S3 上（CI 不设） |

临时凭证三项只配一半会直接抛 `StorageConfigError`（`503 storage_not_configured`），避免"静默回落到
长期凭证"这种线上最典型的 403 成因。`StorageCredentials` 的 `repr` 关闭了凭证字段，`as_log_fields()`
只输出掩码后的 key 尾四位。`tests/test_config_env.py` 会扫描 `app/` 里的 `OSS_*` / `APP_*` 字面量，
逐个要求出现在本表里——加变量不写文档，测试就红。

## 3. 函数契约

```python
presign_get(bucket, key, expires=300, filename=None) -> PresignedUrl   # str 子类，本身就是链接
presign_put(bucket, key, content_type, max_bytes, expires=300) -> PresignedUpload  # dict 子类，带属性访问
build_object_key(org_id, site_id, business_prefix, content_type, *, now=None, object_id=None) -> str
```

`PresignedUrl` 是 `str` 子类（`"response-content-disposition" in presign_get(...)`、直接喂给
`httpx.get()` 都可以），额外挂 `method/bucket/key/expires_in/expires_at/headers`；`PresignedUpload` 是
`dict` 子类（`upload["url"]`、`upload["headers"]`），同时支持 `upload.url` 这种属性写法。两种写法都在
用例里固定，避免"返回值是对象还是字符串"这种集成期争议。

* **有效期**：只允许 `60 <= expires <= min(3600, OSS_PRESIGN_MAX_EXPIRES)`，越界、`None`、`bool`、
  字符串、非整数浮点一律 `ValueError`（`InvalidExpiryError`）。接口层与库函数共用同一个校验器（唯一
  真源），并且**在真正调用签名器之前再 clamp 一次**：即便未来有人绕过校验直接调用，也签不出超窗链接
  （`presign._signed_ttl`，用例 `test_the_server_can_lower_the_expiry_ceiling` 从接口侧验证）。
* **内容类型白名单**：`image/jpeg`、`image/png`、`application/pdf`、
  `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`。大小写与 `; charset=` 会被规范化，
  因为签名头必须逐字节一致，客户端多带一个参数就会让 PUT 变成签名不匹配。
* **key 规则**：`{org_id}/{site_id}/{业务前缀}/{yyyy}/{mm}/{uuid}.{ext}`，业务前缀 1–3 段、每段
  `[a-z0-9][a-z0-9_-]{0,31}`；`../`、绝对路径、`\`、空段、控制字符/NUL、`?`/`#`、超过 512 字符一律
  `InvalidObjectKey`（`ValueError` 子类）。`now` 必须是带时区的 datetime（UTC），否则拒绝——分区目录
  不能跟着进程本地时区漂。下载侧用同一个校验器，所以签名链接永远不会指向桶里任意对象。
* **下载链接**带 `response-content-disposition`：`attachment; filename="ascii"; filename*=UTF-8''…`。
  文件名先取 basename、去控制字符与引号，再按 RFC 5987 编码，避免通过文件名注入响应头。
* **上传**：返回预签名 `PUT`（`Content-Type` 作为签名头，必须原样回传）以及同一 key 的 POST 策略
  （`content-length-range = 1..max_bytes`）。S3 的 PUT 签名无法表达"上界"，只有 POST 策略能让存储服务端
  硬性拒绝超限对象；`max_bytes` 因此有两个落点：接口参数 + 策略条件。这是本单最需要说清的一处取舍。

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

成功响应是普通 payload，另加 `request_id`（上传还有 `audit_id`）。**所有失败**——包括框架自己抛的
404/405/422/413——都是同一个信封：

```json
{"error": {"code": "invalid_expires", "message": "...", "status": 422, "request_id": "8f2c..."}}
```

`request_id` 同时回写到 `X-Request-ID` 响应头；调用方传 `X-Request-ID` 会被沿用（限 64 个可打印 ASCII）。

| 场景 | 状态码 | `error.code` |
| --- | --- | --- |
| 缺身份头 / 非 UUID | 401 | `unauthenticated` |
| key 非法（`../`、绝对路径、空段、非法扩展名、超长、NUL） | 422 | `invalid_object_key` |
| 桶名非法 | 422 | `invalid_bucket` |
| key 前缀不是当前 `org_id` | 403 | `org_scope_violation` |
| 对象不存在 | 404 | `object_not_found` |
| 内容类型不在白名单 | 422 | `unsupported_content_type` |
| 有效期越界 / `max_bytes` 越界 | 422 | `invalid_expires` / `invalid_max_bytes` |
| 请求体/参数不合 schema（含未知字段） | 422 | `validation_error` |
| 环境变量缺失或 STS 只配一半 | 503 | `storage_not_configured` |
| 审计库不可写（且未开 fail open） | 503 | `audit_unavailable` |
| `APP_AUTH_MODE=iam` 但适配器未接 | 503 | `iam_not_wired` |
| `APP_AUTH_MODE` 是 `stub`/`iam` 以外的值 | 503 | `auth_misconfigured` |
| 存储服务不可达 | 502 | `storage_unavailable` |
| 未捕获异常 | 500 | `internal_error`（不含堆栈、不回显入参） |
| 框架自己抛的 404 / 405 / 413 / 400（路由、方法、请求体上限、无法解码的请求） | 同左 | `not_found` / `method_not_allowed` / `payload_too_large` / `bad_request` |

跨组织一律 403 而不是 404：对象可能真的存在，我们只是拒绝为它签名；拒绝告警只记 `key`，而 key 的第一段
就是所属 `org_id`，审计时看 key 即可对齐 S2-IAM 的数据范围。请求体里塞 `org_id` 不会生效（`extra="forbid"`，
直接 422 `validation_error` 并指出 `body.org_id`）——作用域只来自依赖注入。

所有入参（`key`、`bucket`、`expires`、请求体 schema）都在**访问存储服务之前**校验完：越界的 `expires`
即便对象不存在也回 422 `invalid_expires`，不会退化成"取决于后端状态"的 404/502，畸形请求也不会白花一次
`HEAD` 往返。`download-url` 的 404 只留给"参数全部合法、对象确实不在"这一种情况。

## 5. 对接点

**S2-IAM**：`app/api/deps.py` 的 `get_current_user()` 是唯一知道"调用者是谁"的地方。接真身份时只换这一个
函数，`APP_AUTH_MODE=iam` 会把 Header 桩整个关掉（未实现前返回 503），生产 profile 不会误信任调试头：

```python
claims = await iam.introspect(request.headers["authorization"])
return CurrentUser(user_id=claims.sub, org_id=claims.org_id, site_id=claims.site_id, roles=claims.roles)
```

**S2-INFRA（云环境/桶）**：需要提供 endpoint、Region、桶名与凭证轮换方式（`OSS_STS_*` 三项，建议有效期
≤ 1 小时），并在桶侧配置 CORS（`PUT`、`GET`，允许 `Content-Type` 头）与"禁止公开读"策略。轮换不需要重启
进程：S3 客户端按 endpoint/凭证指纹缓存，`OSS_*` 变化后的第一次请求会重建客户端（`test_rotated_credentials_are_used_by_the_next_request`）。
**签发审计**：`OSS_AUDIT_DSN` 指向平台库，`migrations/` 里的 revision 由集成方随其他迁移一起执行；
若相邻工单已有审计表，实现 `record_issue()` 的同名适配即可，接口层不用改。
**上游业务**：上传成功后由业务工单回写附件表（本单不做），业务侧读取时仍应按扩展名二次校验内容。

## 6. 运行与测试

```bash
pip install -r requirements.txt -r requirements-test.txt
python -m pytest                      # 本地：自动拉起 moto S3（真实 HTTP，非 Stubber）
python -m uvicorn app.main:app --reload

# 迁移三步（对应 evidence/migrations.txt）
export OSS_AUDIT_DSN=sqlite:///./var/audit.db
python -m alembic upgrade head        # 1) 建表
python -m alembic downgrade base      # 2) 回退
python -m alembic upgrade head        # 3) 再上，验证可重复
python -m alembic current
```

用容器里的 MinIO 跑（与 CI 同一套）：

```bash
docker compose -f docker-compose.test.yml up -d minio
export OSS_ENDPOINT=http://127.0.0.1:9000 OSS_BUCKET=member-space-test \
       OSS_ACCESS_KEY_ID=minioadmin OSS_ACCESS_KEY_SECRET=minioadmin \
       OSS_REGION=us-east-1 OSS_FORCE_PATH_STYLE=true S3_TEST_ENDPOINT=http://127.0.0.1:9000
python -m pytest
```

`S3_TEST_ENDPOINT` 一旦设置，测试不再起 moto，直接打该端点；`minio` 标记的用例只在端点通过
`/minio/health/live` 探活时运行（无 Docker 的开发机可用 `S3_TEST_ALLOW_ANY_ENDPOINT=1` 把它指向另一套
真实 S3，CI 不设）。原因写在 `tests/test_minio_server_enforcement.py` 顶部：mock 不校验预签名有效期、
不校验签名头、不校验 POST 策略大小，这几条只有真 MinIO 能证明。CI（`.github/workflows/ci.yml`）用
`docker compose` 起 MinIO 后跑迁移三步与全套测试，本地跑出的 `skipped` 在 CI 里都是 `passed`。

镜像用 `bitnamilegacy/minio:2025.7.23-debian-12-r5`：上游 `minio/minio` 的 Docker Hub 仓库与 `dl.min.io`
的社区二进制在 2025 年已下架，Bitnami 这个 tag 里仍是官方 MinIO 服务端二进制；CI 把
`docker compose logs` 的启动横幅写进 `evidence/minio-banner.txt`，可核对 `MinIO Object Storage Server`
字样与版本。

## 7. 签名有效性的独立验证

只信 SDK 是不够的：签约方和验证方是同一份代码时，"签名对不对"其实没被验证过。所以 `tests/sigv4_verify.py`
用 `hashlib`/`hmac` 重新实现了一遍 SigV4 query 认证（不 import botocore），做三件事：

1. 从 URL 与 secret 重算签名，与 SDK 产出的签名逐字节比对（`test_download_link_verifies_with_the_independent_implementation`）；
2. 证明篡改真的会失效：改路径、改 `X-Amz-Expires`、加一个查询参数、截断签名——四种改法都判为不合法的签名；
3. 用**回填时间戳**签出"签名有效但窗口已过"的链接，让过期用例不必每次等满 60 秒
   （`test_backdated_but_correctly_signed_link_is_403_expired`，同时用同一份代码签一条当前时间的链接做对照，
   证明服务端拒绝的是"过期"而不是"签名错误"）。

`presign_put` 的 `Content-Type` 是不是真被签名，也是用同一套逻辑确认的：`X-Amz-SignedHeaders=content-type;host`，
少带这个头就验不过，带错值 MinIO 直接 403（`test_presigned_put_rejects_a_different_content_type`）。

## 8. 日志与脱敏

签名链接本身就是凭证，所以工具库的日志字段严格固定为 `bucket`、`key`、`expires`（HTTP 层另加
`request_id`，用于和响应/审计对齐），不记 URL、不记请求头、不记 `max_bytes`/`content_type`。
第二道防线是 `redaction.install_log_redaction()`：给 `app`、`app.core.storage`、`app.api.storage`、
`app.core.audit` 装上 `RedactingFilter`，把 `X-Amz-Signature=…`、`X-Amz-Credential=…`、
`X-Amz-Security-Token=…` **连同字段名整段**替换为 `[redacted]`（只掩码数值的话字段名还在，文本搜索仍会
命中；字段名本身没有运维价值）。用例
`test_presign_log_carries_exactly_bucket_key_expires` 反向固定"到底记了什么"，`test_filter_scrubs_a_url_that_reaches_the_logger`
证明即使有 URL 漏进日志也会被清掉。CI 里另有一条独立步骤对 pytest 输出做同样的文本扫描。

## 9. 验收对照

| 验收 | 用例（`python -m pytest`） |
| --- | --- |
| 1. 有效期越界 | `test_presign_get.py::test_expires_out_of_range_raises_value_error`、`test_api_download_url.py::test_expiry_window_is_enforced`、`test_api_upload_url.py::test_the_server_can_lower_the_expiry_ceiling` |
| 1. 非法 key | `test_keys.py::test_validate_object_key_rejections`、`test_api_download_url.py::test_invalid_keys_are_rejected`、`test_input_hardening.py::test_hostile_download_keys_are_client_errors` |
| 1. 非白名单类型 | `test_presign_put.py::test_content_type_allow_list`、`test_api_upload_url.py::test_unsupported_content_type` |
| 1. 跨 org 访问 | `test_api_download_url.py::test_other_org_key_is_forbidden`、`test_api_upload_url.py::test_reupload_to_a_foreign_key_is_forbidden` |
| 2. 过期链接 403（MinIO） | `test_minio_server_enforcement.py::test_expired_presigned_url_returns_403`（等满窗口）、`::test_backdated_but_correctly_signed_link_is_403_expired`（快速路径） |
| 3. 日志无签名材料 | `test_log_redaction.py::test_api_logs_are_free_of_signature_material`、`::test_presign_log_carries_exactly_bucket_key_expires` + CI 的文本扫描步骤 |
| 4. 环境变量齐全、无硬编码凭证 | `test_config_env.py::test_no_hardcoded_credentials_in_package`、`::test_readme_documents_every_environment_variable` |

`evidence/` 里的运行记录：

| 文件 | 内容 |
| --- | --- |
| `evidence/pytest-full.txt` | 本地全量 `python -m pytest -v` 输出（333 passed / 8 skipped，跳过项为需要真 MinIO 的用例，跳过原因可见） |
| `evidence/pytest-minio-ci.txt` | GitHub Actions 上针对真 MinIO 容器的全量输出（无跳过） |
| `evidence/minio-banner.txt` | CI 容器日志里的 MinIO 启动横幅（`MinIO Object Storage Server` + 版本） |
| `evidence/migrations.txt` | 迁移三步的完整命令与退出码（本地；upgrade / downgrade / upgrade，全部 rc=0） |
| `evidence/migrations-ci.txt` | 同一套迁移命令在 CI 里的原始输出（全部 rc=0） |
| `evidence/http-demo.txt` | 起 uvicorn 后的真实 HTTP 演示：签发、PUT、GET、跨 org 403、越界 422、过期 403 |
| `evidence/log-contract.txt` | 一次签发 + 一次越权拒绝的日志字段原样输出（只有 bucket/key/expires[/request_id]） |
| `evidence/log-transcript.txt` | HTTP 一轮（上传/下载/越权）中 app.* logger 的全部可审计字段转写（`pathname`/`process`/`created` 等机器相关字段已剔除，`key` 归一为占位符；`OSS_WRITE_EVIDENCE=1` 时才重写，普通 `pytest` 不会改动它） |
| `evidence/log-scan.txt` | 对上述日志做签名材料文本扫描的结果（命中 0） |
| `evidence/ci-minio-run.md` | CI 运行链接、容器版本、汇总行与结论 |

## 10. 边界与已知取舍

* 签名器是**离线**的：`generate_presigned_url` 不发网络请求，所以"bucket 不存在/凭证无权限"要等客户端
  真正上传或下载时才暴露；接口层的 `download-url` 会用一次 `HEAD` 探活对象并返回 404。
* 审计表是本单唯一自建表（`storage_presign_audit`），默认关闭（`OSS_AUDIT_DSN` 不设即不落库）。
  默认 fail closed：写不进审计就不发链接；确有可用性优先的场景可用 `OSS_AUDIT_FAIL_OPEN=true` 显式降级。
* 未做下载次数限流、病毒扫描与内容嗅探：`Content-Type` 靠签名头固定，业务侧读取时仍应二次校验。
* 上传完成后不回写业务附件表（相邻工单负责）；`audit_id` 与 `request_id` 已透出，便于业务侧串起来。
* 身份桩（`APP_AUTH_MODE=stub`）只用于本单联调，`iam` 模式下它会整体关闭，不会在生产 profile 里生效。
