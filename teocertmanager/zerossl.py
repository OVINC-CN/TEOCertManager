"""调用 ZeroSSL REST API 并校验签发的证书。"""

import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from .models import CERTIFICATE_KEY_LENGTHS, JobError, Settings

LOG = logging.getLogger(__name__)

ECDSA_CSR_PARAMETERS = {
    384: (ec.SECP384R1, hashes.SHA384),
    512: (ec.SECP521R1, hashes.SHA512),
}


def normalize_dns(name: str) -> str:
    """统一 DNS 名称的大小写和结尾点。"""
    return name.rstrip(".").lower()


def create_csr(domain: str, key_type: str, key_length: int) -> tuple[bytes, bytes]:
    """按配置为单个域名生成私钥和 CSR。"""
    if key_length not in CERTIFICATE_KEY_LENGTHS.get(key_type, ()):
        raise JobError("生成证书请求", "UnsupportedCertificateKey")
    try:
        if key_type == "RSA":
            private_key = rsa.generate_private_key(
                public_exponent=65537, key_size=key_length
            )
            signature_hash = hashes.SHA256()
        else:
            curve, hash_algorithm = ECDSA_CSR_PARAMETERS[key_length]
            private_key = ec.generate_private_key(curve())
            signature_hash = hash_algorithm()
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False
            )
            .sign(private_key, signature_hash)
        )
    except ValueError, TypeError:
        raise JobError("生成证书请求", "InvalidCertificateRequest") from None
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return private_pem, csr.public_bytes(serialization.Encoding.PEM)


@dataclass(frozen=True)
class IssuedCertificate:
    """已校验的完整证书链和叶子证书有效期。"""

    fullchain: str
    not_before: datetime
    not_after: datetime


class ZeroSSL:
    """封装证书申请、DNS 验证、状态查询、下载和吊销。"""

    def __init__(self, settings: Settings, session: requests.Session) -> None:
        """使用数据库提供的 API 密钥和超时设置。"""
        self.api_key = settings.zerossl_api_key
        self.timeout = settings.http_timeout_seconds
        self.session = session

    def _request(
        self, method: str, path: str, stage: str, data: dict | None = None
    ) -> dict[str, Any]:
        """记录响应体，并将服务端错误码转换为任务错误。"""
        try:
            response = self.session.request(
                method,
                f"https://api.zerossl.com/{path}",
                headers={"Authorization": f"ApiKey {self.api_key}"},
                data=data,
                timeout=self.timeout,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            raise JobError(stage, type(exc).__name__) from None

        LOG.info(
            response.text,
            extra={
                "provider": "zerossl",
                "method": method,
                "path": f"/{path}",
                "stage": stage,
                "status_code": response.status_code,
            },
        )
        try:
            body = response.json()
        except ValueError:
            raise JobError(
                stage,
                f"HTTP{response.status_code}" if not response.ok else "InvalidJSON",
            ) from None
        if not isinstance(body, dict):
            raise JobError(stage, "InvalidResponse")
        if body.get("success") is False:
            error = body.get("error")
            error = error if isinstance(error, dict) else {}
            code = error.get("type") or error.get("code") or "ZeroSSLRejected"
            raise JobError(stage, str(code))
        if not 200 <= response.status_code < 300:
            raise JobError(stage, f"HTTP{response.status_code}")
        return body

    def create(self, domain: str, csr: bytes, days: int) -> dict[str, Any]:
        """创建只包含配置域名的签发订单，并校验返回的订单 ID。"""
        certificate = self._request(
            "POST",
            "certificates",
            "创建 ZeroSSL 订单",
            {
                "certificate_domains": domain,
                "certificate_csr": csr.decode("ascii"),
                "certificate_validity_days": days,
                "strict_domains": 1,
            },
        )
        order_id = certificate.get("id")
        if not isinstance(order_id, str) or not re.fullmatch(
            r"[a-zA-Z0-9_-]{1,64}", order_id
        ):
            raise JobError("创建 ZeroSSL 订单", "MissingZeroSSLOrderId")
        return certificate

    def get(self, order_id: str) -> dict[str, Any]:
        """读取订单的最新签发状态。"""
        return self._request("GET", f"certificates/{order_id}", "查询 ZeroSSL 订单")

    def revoke_if_unexpired(self, order_id: str) -> bool:
        """查询 ZeroSSL 状态，仅吊销仍在有效期内的已签发证书。"""
        certificate = self.get(order_id)
        status = certificate.get("status")
        if status in ("expired", "revoked", "cancelled", "draft", "pending_validation"):
            return False
        if status not in ("issued", "expiring_soon"):
            raise JobError("查询 ZeroSSL 订单", "UnexpectedZeroSSLOrderStatus")

        try:
            expires_at = datetime.fromisoformat(certificate["expires"])
        except KeyError, TypeError, ValueError:
            raise JobError("查询 ZeroSSL 订单", "InvalidZeroSSLExpiration") from None
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at <= datetime.now(UTC):
            return False

        result = self._request(
            "POST", f"certificates/{order_id}/revoke", "吊销 ZeroSSL 证书"
        )
        if result.get("success") != 1:
            raise JobError("吊销 ZeroSSL 证书", "InvalidZeroSSLRevocationResponse")
        return True

    def verify(self, order_id: str) -> dict[str, Any] | None:
        """触发 CNAME 验证，权威解析尚未可见时交给任务继续轮询。"""
        try:
            return self._request(
                "POST",
                f"certificates/{order_id}/challenges",
                "验证 ZeroSSL 域名",
                {
                    "validation_method": "CNAME_CSR_HASH",
                },
            )
        except JobError as exc:
            if exc.code == "domain_control_validation_failed":
                return None
            raise

    @staticmethod
    def challenge(certificate: dict[str, Any], domain: str) -> tuple[str, str]:
        """从当前订单读取填写到 DNSPod 的 CNAME 主机名和目标值。"""
        try:
            records = certificate["validation"]["other_methods"]
            record = records.get(domain) or records[domain.removeprefix("*.")]
            return normalize_dns(record["cname_validation_p1"]), normalize_dns(
                record["cname_validation_p2"]
            )
        except AttributeError, KeyError, TypeError:
            raise JobError("读取 ZeroSSL 验证记录", "InvalidCnameChallenge") from None

    def download(
        self, order_id: str, domain: str, private_key: bytes
    ) -> IssuedCertificate:
        """下载证书链，并校验证书域名、与订单私钥的匹配关系及有效期。"""
        body = self._request(
            "GET",
            f"certificates/{order_id}/download/json?include_cross_signed=1",
            "下载 ZeroSSL 证书",
        )
        try:
            leaf_pem = body["certificate.crt"].strip()
            chain_pem = body["ca_bundle.crt"].strip()
            certificate = x509.load_pem_x509_certificate(leaf_pem.encode("ascii"))
            x509.load_pem_x509_certificates(chain_pem.encode("ascii"))
            key = serialization.load_pem_private_key(private_key, password=None)
            san = certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
        except AttributeError, KeyError, TypeError, ValueError, x509.ExtensionNotFound:
            raise JobError("校验 ZeroSSL 证书", "InvalidCertificatePayload") from None

        public_key = certificate.public_key()
        if domain not in {
            normalize_dns(value) for value in san.get_values_for_type(x509.DNSName)
        }:
            raise JobError("校验 ZeroSSL 证书", "CertificateDomainMismatch")
        if public_key != key.public_key():
            raise JobError("校验 ZeroSSL 证书", "CertificateKeyMismatch")
        if (
            not certificate.not_valid_before_utc
            <= datetime.now(UTC)
            < certificate.not_valid_after_utc
        ):
            raise JobError("校验 ZeroSSL 证书", "CertificateOutsideValidity")
        return IssuedCertificate(
            f"{leaf_pem}\n{chain_pem}\n",
            certificate.not_valid_before_utc,
            certificate.not_valid_after_utc,
        )
