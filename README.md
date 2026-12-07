# TEOCertManager

一次性 Python Job。根据 MySQL 配置向 ZeroSSL 申请 RSA 或 ECDSA 证书，通过 DNSPod 验证，上传到腾讯云 SSL，部署至 EdgeOne，并清理数据库记录的过期证书。

## 初始化 MySQL

在准备好的 MySQL 8 数据库中，由运维按编号依次执行 `support-files/sql/` 下尚未执行的脚本。升级到本版本需在启动 Job 前执行到 `0005_add_certificate_metadata.sql`。Job 的数据库账号需要读写这些表的权限。

通过运维渠道填入 `job_settings` 的唯一一行，并添加已接入 EdgeOne 的域名。下列占位值由运维替换，正式凭据通过参数化操作录入。

```sql
INSERT INTO job_settings (id, tencent_secret_id, tencent_secret_key, zerossl_api_key)
VALUES (1, '<腾讯云 SecretId>', '<腾讯云 SecretKey>', '<ZeroSSL API Key>');

INSERT INTO domains (zone_id, domain, dns_zone)
VALUES ('<TEO Zone ID>', 'www.example.com', 'example.com');
```

`tencent_session_token` 可用于临时凭据。`certificate_validity_days` 默认是 `90`，`200` 和旧参数 `365` 选择 ZeroSSL 年度档位。签发的实际有效期取自证书。HTTP 超时和轮询时长可在 `job_settings` 中修改。

在 `job_settings` 中直接填写大写密钥类型和整数长度。默认值和旧版 `certificate_curve` 迁移后的值均为 ECDSA 384。配置变更适用于新订单，进行中的订单继续使用已保存的私钥和 CSR。

| `certificate_key_type` | `certificate_key_length` | 密钥 |
| --- | --- | --- |
| `RSA` | `4096` | RSA 4096 |
| `ECDSA` | `384` | ECDSA P-384（`secp384r1`） |
| `ECDSA` | `512` | ECDSA P-521（`secp521r1`，CSR 使用 SHA-512） |

例如，切换到 RSA 4096 时同时更新两个字段，以满足数据库的组合约束。

```sql
UPDATE job_settings
SET certificate_key_type = 'RSA', certificate_key_length = 4096
WHERE id = 1;
```

`job_settings.renewal_threshold_min` 和 `renewal_threshold_max` 配置剩余有效期的比例范围，保留两位小数，需满足 `0 < min < max < 1`。默认 30%～50%，对应 90 天证书到期前 27～45 天。每轮 Job 以 0.01 为步长为每张待检查的证书抽取一次阈值，剩余有效期比例低于该阈值时发起续签。下轮运行重新抽取。升级时将旧版自定义阈值和其 75% 分别取两位小数作为上限和下限，必要时调整边界以保留有效范围。

腾讯云账号需要 DNSPod 的 `DescribeRecordList`、`DescribeRecord`、`CreateRecord`、`DeleteRecord`，SSL 的 `UploadCertificate`、`DescribeCertificate`、`DeleteCertificate`，以及 EdgeOne 的 `DescribeAccelerationDomains`、`ModifyHostsCertificate` 权限。仓库中的 Job 每个域名管理一张 TEO 服务端证书，绑定时向 TEO 提交该证书 ID。

`domains.current_cert_id` 默认为 `NULL`。如要纳入已存在的证书，先把它的 ID 和 UTC 起止时间录入 `certificates`（如有 ZeroSSL 证书 ID，可同时填入 `zerossl_id`），再更新域名引用。清理本地记录已过期的证书时，Job 会先查询关联证书在 ZeroSSL 的状态，吊销已签发且仍在有效期内的证书，再提交腾讯云删除。查询或吊销失败的证书留待下次清理重试。数据库及其备份应限制访问，因为其中保存云端凭据以及尚未上传的证书私钥。

Job 上传新签发的证书后，将申请域名写入 `certificates.common_name`，并将入库时的 UTC 时间写入 `certificates.issued_at`，精确到微秒。重复保存同一张证书时保留已记录的 `issued_at`。历史证书的这两个字段迁移后为 `NULL`，手工导入时可填写已知值。

## 运行

| 环境变量 | 用途 |
| --- | --- |
| `DB_HOST` | MySQL 主机名 |
| `DB_PORT` | MySQL 端口，默认 `3306` |
| `DB_NAME` | 数据库名 |
| `DB_USER` | 运行账号 |
| `DB_PASSWORD` | 运行账号密码 |
| `DB_SSL_CA` | 可选的 MySQL CA PEM 文件路径，配置后校验服务器证书和主机名 |
| `TZ` | 容器时区，可选，例如 `Asia/Shanghai` |

```sh
mise exec -- python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py
```

也可以使用镜像，由外部调度器定时启动。下例将已注入执行环境的数据库连接参数传给容器。

```sh
docker build --platform linux/amd64 -t teocertmanager:local .
docker run --rm --platform linux/amd64 \
  -e DB_HOST -e DB_PORT -e DB_NAME -e DB_USER -e DB_PASSWORD \
  -e TZ=Asia/Shanghai teocertmanager:local
```

Job 在每轮处理各域名前，按站点 ID 和域名查询 EdgeOne。域名不存在时记录 INFO 日志并跳过，计入汇总的 `skipped`。查询出错时按域名处理失败记录。ZeroSSL 签发超过本轮等待时间时保存进度。EdgeOne 绑定接口返回成功后，Job 当轮更新 `domains.current_cert_id`，后续按数据库记录判断是否续签。退出码 `0` 表示本轮无操作失败或已有 Job 在运行。退出码 `1` 表示至少一项操作失败。

日志以逐行 JSON 写入 stdout，`time` 使用容器时区。任务进度使用 `INFO`，任务失败使用 `ERROR`。域名、Zone ID 和证书 ID 等业务维度作为独立字段输出。计数、任务汇总、错误摘要和 API 响应体写入 `msg`，API 的 HTTP 状态码写入 `status_code`。错误摘要包含失败阶段、错误码或异常类型，以及可用的请求 ID 和证书 ID。

推送合法的 Git Tag 后，GitHub Actions 会发布 `ghcr.io/ovinc-cn/teocertmanager:<Git Tag>`，架构为 `linux/amd64`。例如 Git Tag `v1.2.3` 对应同名的唯一镜像标签。

## Python 代码格式

Ruff 版本由 `mise.toml` 固定，格式和 lint 规则集中在 `pyproject.toml`。格式采用 Black 兼容风格，行宽为 88 字符。分支推送和 Pull Request 会运行 lint 和格式检查。

```sh
mise run format  # 自动修复并格式化
mise run lint    # 检查 lint 和格式
```
