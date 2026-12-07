"""定义任务配置、持久化状态和可以安全记录的错误。"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal

CERTIFICATE_KEY_LENGTHS = {
    "RSA": (4096,),
    "ECDSA": (384, 512),
}


class JobError(Exception):
    """携带用于任务处理和日志的错误字段。"""

    def __init__(
        self, stage: str, code: str, request_id: str = "", *, cert_id: str = ""
    ) -> None:
        """限制可写入日志的服务端字段格式。"""
        self.stage = stage
        self.code = self._token(code) or "UnknownError"
        self.request_id = self._token(request_id)
        self.cert_id = self._token(cert_id)
        details = f"stage={stage} code={self.code} request_id={self.request_id or '-'}"
        super().__init__(
            f"{details} cert_id={self.cert_id}" if self.cert_id else details
        )

    @staticmethod
    def _token(value: str) -> str:
        """接受错误码和请求 ID 使用的常见字符。"""
        return (
            value
            if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", value)
            else ""
        )


@dataclass(frozen=True)
class Settings:
    """从 MySQL 单行配置读取的证书签发及云端访问设置。"""

    tencent_secret_id: str = field(repr=False)
    tencent_secret_key: str = field(repr=False)
    tencent_session_token: str | None = field(repr=False)
    zerossl_api_key: str = field(repr=False)
    certificate_key_type: str
    certificate_key_length: int
    certificate_validity_days: int
    http_timeout_seconds: int
    poll_interval_seconds: int
    issuance_wait_seconds: int
    renewal_threshold_min: Decimal
    renewal_threshold_max: Decimal


@dataclass(frozen=True)
class Domain:
    """一个已接入 EdgeOne、由 DNSPod 提供权威解析的域名。"""

    id: int
    zone_id: str
    domain: str
    dns_zone: str
    current_cert_id: str | None


@dataclass(frozen=True)
class Certificate:
    """证书中心 ID、申请域名和 UTC 时间。"""

    cert_id: str
    not_before: datetime
    not_after: datetime
    deleted_at: datetime | None = None
    common_name: str | None = None
    issued_at: datetime | None = None

    def needs_renewal(self, now: datetime, threshold: Decimal) -> bool:
        """以整数微秒比较剩余有效期比例，恰好等于阈值时跳过续签。"""
        numerator, denominator = threshold.as_integer_ratio()
        microsecond = timedelta(microseconds=1)
        remaining = (self.not_after - now) // microsecond
        lifetime = (self.not_after - self.not_before) // microsecond
        return remaining * denominator < lifetime * numerator


@dataclass(frozen=True)
class Order:
    """域名当前的 ZeroSSL 申请及上传和验证进度。"""

    domain_id: int
    attempt_id: str
    dns_zone: str
    validity_days: int
    private_key_pem: bytes | None = field(default=None, repr=False)
    csr_pem: bytes | None = field(default=None, repr=False)
    zerossl_id: str | None = None
    dns_name: str | None = None
    dns_target: str | None = None
    dns_record_id: int | None = None
    verified: bool = False
    uploaded_cert_id: str | None = None
