"""编排一次证书同步、签发、部署和过期清理。"""

import logging
import re
import time
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
from random import randint

from pymysql import MySQLError

from .database import Database
from .models import Certificate, Domain, JobError, Order, Settings
from .tencent import TencentCloud
from .zerossl import ZeroSSL, create_csr, normalize_dns

LOG = logging.getLogger(__name__)


def error_details(error: Exception, stage: str) -> str:
    """生成可安全写入日志消息的任务错误摘要。"""
    if isinstance(error, JobError):
        details = f"{error.stage}（{error.code}）"
        if error.request_id:
            details += f"，请求 ID {error.request_id}"
        if error.cert_id:
            details += f"，证书 ID {error.cert_id}"
        return details
    code = type(error).__name__
    if isinstance(error, MySQLError) and error.args and isinstance(error.args[0], int):
        code = f"MySQL{error.args[0]}"
    return f"{stage}（{code}）"


class CertificateJob:
    """逐个处理域名，并在域名处理结束后清理证书历史。"""

    def __init__(
        self,
        database: Database,
        settings: Settings,
        zerossl: ZeroSSL,
        cloud: TencentCloud,
    ) -> None:
        """接收同一次运行共用的数据库和 API 客户端。"""
        self.database = database
        self.settings = settings
        self.zerossl = zerossl
        self.cloud = cloud
        self._renewal_thresholds: dict[str, Decimal] = {}

    def run(self) -> int:
        """执行全部域名和证书清理，返回一次运行的退出码。"""
        self._renewal_thresholds.clear()
        domains = self.database.domains()
        LOG.info("已读取域名配置 count=%d", len(domains))
        complete = pending = skipped = domain_errors = deleted = cleanup_errors = 0
        for domain in domains:
            try:
                result = self.process_domain(domain)
                if result is None:
                    skipped += 1
                elif result:
                    complete += 1
                else:
                    pending += 1
            except Exception as exc:
                domain_errors += 1
                cert_id = exc.cert_id if isinstance(exc, JobError) else None
                LOG.error(
                    "域名处理失败，%s",
                    error_details(exc, "处理域名"),
                    extra={
                        "domain": domain.domain,
                        "zone_id": domain.zone_id,
                        "cert_id": cert_id or domain.current_cert_id,
                    },
                )

        expired_certificates = self.database.expired_certificates(datetime.now(UTC))
        LOG.info("开始清理过期证书 count=%d", len(expired_certificates))
        for cert_id, zerossl_id in expired_certificates:
            try:
                if zerossl_id:
                    self.database.check_connection()
                    if self.zerossl.revoke_if_unexpired(zerossl_id):
                        LOG.info(
                            "ZeroSSL 证书已吊销",
                            extra={"cert_id": cert_id, "zerossl_id": zerossl_id},
                        )
                self.database.check_connection()
                was_deleted, request_id = self.cloud.delete_certificate(cert_id)
                self.database.mark_deleted(cert_id)
                deleted += 1
                LOG.info(
                    "过期证书已删除" if was_deleted else "过期证书已不存在",
                    extra={"cert_id": cert_id, "request_id": request_id or None},
                )
            except Exception as exc:
                cleanup_errors += 1
                LOG.error(
                    "过期证书删除失败，%s",
                    error_details(exc, "清理过期证书"),
                    extra={"cert_id": cert_id, "zerossl_id": zerossl_id},
                )

        LOG.info(
            "任务汇总 complete=%d pending=%d skipped=%d domain_errors=%d "
            "deleted=%d cleanup_errors=%d",
            complete,
            pending,
            skipped,
            domain_errors,
            deleted,
            cleanup_errors,
        )
        return int(bool(domain_errors or cleanup_errors))

    def process_domain(self, domain: Domain) -> bool | None:
        """检查域名是否接入 EO，再处理证书。跳过时返回 None。"""
        domain = replace(
            domain,
            domain=normalize_dns(domain.domain),
            dns_zone=normalize_dns(domain.dns_zone),
        )
        dns_subject = domain.domain.removeprefix("*.")
        if (
            not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", dns_subject)
            or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", domain.dns_zone)
            or (
                dns_subject != domain.dns_zone
                and not dns_subject.endswith(f".{domain.dns_zone}")
            )
            or not domain.zone_id
        ):
            raise JobError("校验域名配置", "InvalidDomainOrDnsZone")

        if not self.cloud.acceleration_domain_exists(domain):
            LOG.info(
                "跳过域名，EdgeOne 中不存在",
                extra={"domain": domain.domain, "zone_id": domain.zone_id},
            )
            return None

        LOG.info(
            "开始处理域名",
            extra={
                "domain": domain.domain,
                "zone_id": domain.zone_id,
                "cert_id": domain.current_cert_id,
            },
        )
        order = self.database.order(domain)
        if order:
            LOG.info(
                "继续处理证书申请",
                extra={
                    "domain": domain.domain,
                    "zerossl_id": order.zerossl_id,
                    "cert_id": order.uploaded_cert_id,
                },
            )
            return self._process_order(domain, order)

        reason = "当前证书为空"
        if domain.current_cert_id is not None:
            certificate = self.database.certificate(domain.current_cert_id)
            valid_from = certificate.not_before.isoformat(timespec="seconds")
            valid_until = certificate.not_after.isoformat(timespec="seconds")
            validity = f"当前证书有效期为 {valid_from} 至 {valid_until}"
            now = datetime.now(UTC)
            if certificate.deleted_at is not None:
                deleted_at = certificate.deleted_at.isoformat(timespec="seconds")
                reason = f"当前证书已于 {deleted_at} 删除"
            elif certificate.not_after <= now:
                reason = "当前证书已过期"
            else:
                threshold = self._renewal_threshold(certificate.cert_id)
                threshold_label = f"{threshold:.0%}"
                if certificate.needs_renewal(now, threshold):
                    reason = f"剩余有效期比例低于本轮续签阈值 {threshold_label}"
                else:
                    LOG.info(
                        "当前证书无需续签，剩余有效期比例达到本轮续签阈值 %s。%s",
                        threshold_label,
                        validity,
                        extra={"domain": domain.domain, "cert_id": certificate.cert_id},
                    )
                    return True
            reason = f"{reason}。{validity}"

        key_type = self.settings.certificate_key_type
        key_length = self.settings.certificate_key_length
        LOG.info(
            "开始签发证书，%s。新证书申请有效期 %d 天，密钥 %s %d",
            reason,
            self.settings.certificate_validity_days,
            key_type,
            key_length,
            extra={"domain": domain.domain, "cert_id": domain.current_cert_id},
        )
        private_key, csr = create_csr(domain.domain, key_type, key_length)
        order = self.database.start_order(
            domain, self.settings.certificate_validity_days, private_key, csr
        )
        return self._process_order(domain, order)

    def _renewal_threshold(self, cert_id: str) -> Decimal:
        """同一轮中每张证书只按百分之一的步长抽取一次阈值。"""
        threshold = self._renewal_thresholds.get(cert_id)
        if threshold is None:
            minimum = int(self.settings.renewal_threshold_min * 100)
            maximum = int(self.settings.renewal_threshold_max * 100)
            threshold = Decimal(randint(minimum, maximum)) / 100
            self._renewal_thresholds[cert_id] = threshold
        return threshold

    def _process_order(self, domain: Domain, order: Order) -> bool:
        """完成上传和验证记录清理，EdgeOne 受理绑定后保存结果。"""
        if order.uploaded_cert_id is None:
            uploaded = self._issue_and_upload(domain, order)
            if uploaded is None:
                return False
            order = uploaded

        cleanup_error = None
        try:
            order = self._clear_challenge(domain, order)
        except JobError as exc:
            cleanup_error = exc

        cert_id = order.uploaded_cert_id
        certificate = self.database.certificate(cert_id)
        if certificate.deleted_at is not None or certificate.not_after <= datetime.now(
            UTC
        ):
            if cleanup_error is not None:
                raise JobError(
                    cleanup_error.stage,
                    cleanup_error.code,
                    cleanup_error.request_id,
                    cert_id=cert_id,
                )
            self.database.remove_order(order)
            raise JobError(
                "部署已上传证书", "UploadedCertificateUnavailable", cert_id=cert_id
            )

        try:
            if domain.current_cert_id != cert_id:
                self._bind_certificate(domain, cert_id)
                self.database.set_current(domain, cert_id)
        except JobError as exc:
            if exc.code == "CertificateNotFound":
                self.database.mark_deleted(cert_id)
                if cleanup_error is None:
                    self.database.remove_order(order)
            if cleanup_error is not None:
                LOG.error(
                    "DNS 验证记录清理失败，%s",
                    error_details(cleanup_error, "清理 DNS 验证记录"),
                    extra={
                        "domain": domain.domain,
                        "zone_id": domain.zone_id,
                        "cert_id": cert_id,
                    },
                )
            raise JobError(
                exc.stage, exc.code, exc.request_id, cert_id=cert_id
            ) from None

        if cleanup_error is not None:
            raise JobError(
                cleanup_error.stage,
                cleanup_error.code,
                cleanup_error.request_id,
                cert_id=cert_id,
            )
        self.database.remove_order(order)
        return True

    def _issue_and_upload(self, domain: Domain, order: Order) -> Order | None:
        """取得 ZeroSSL 签发结果，校验证书并持久化上传结果。"""
        if order.private_key_pem is None or order.csr_pem is None:
            raise JobError("恢复证书申请", "MissingKeyMaterial")

        if order.zerossl_id is None:
            self.database.check_connection()
            data = self.zerossl.create(
                domain.domain, order.csr_pem, order.validity_days
            )
            order = replace(order, zerossl_id=data["id"])
            self.database.save_order(order)
            LOG.info(
                "已创建 ZeroSSL 订单",
                extra={"domain": domain.domain, "zerossl_id": order.zerossl_id},
            )
        else:
            data = self.zerossl.get(order.zerossl_id)

        order = self._wait_for_issuance(domain, order, data)
        if order is None:
            return None

        issued = self.zerossl.download(
            order.zerossl_id, domain.domain, order.private_key_pem
        )
        LOG.info(
            "已下载并校验证书",
            extra={"domain": domain.domain, "zerossl_id": order.zerossl_id},
        )
        self.database.check_connection()
        cert_id, request_id = self.cloud.upload_certificate(
            issued.fullchain, order.private_key_pem
        )
        order = self.database.save_upload(
            order,
            Certificate(
                cert_id,
                issued.not_before,
                issued.not_after,
                common_name=domain.domain,
            ),
        )
        LOG.info(
            "证书已上传，有效期至 %s",
            issued.not_after.isoformat(timespec="seconds"),
            extra={
                "domain": domain.domain,
                "cert_id": cert_id,
                "request_id": request_id or None,
            },
        )
        return order

    def _wait_for_issuance(
        self, domain: Domain, order: Order, data: dict
    ) -> Order | None:
        """在有限时间内尝试域名验证和签发，超时后保留状态供下次运行。"""
        deadline = time.monotonic() + self.settings.issuance_wait_seconds
        challenge_ready = False
        previous_status = None
        while True:
            status = data.get("status")
            if status not in (
                "draft",
                "pending_validation",
                "issued",
                "expiring_soon",
                "cancelled",
                "revoked",
                "expired",
            ):
                raise JobError("等待证书签发", "UnexpectedZeroSSLOrderStatus")
            if status != previous_status:
                LOG.info(
                    "ZeroSSL 订单状态为 %s",
                    status,
                    extra={"domain": domain.domain, "zerossl_id": order.zerossl_id},
                )
                previous_status = status
            if status in {"issued", "expiring_soon"}:
                return order
            if status in {"cancelled", "revoked", "expired"}:
                order = self._clear_challenge(domain, order)
                self.database.remove_order(order)
                raise JobError("等待证书签发", f"ZeroSSLOrder.{status}")
            if not order.verified:
                if not challenge_ready:
                    order = self._prepare_challenge(domain, order, data)
                    challenge_ready = True
                self.database.check_connection()
                result = self.zerossl.verify(order.zerossl_id)
                if result is not None:
                    order = replace(order, verified=True)
                    self.database.save_order(order)
                    LOG.info(
                        "ZeroSSL 已受理 DNS 验证",
                        extra={"domain": domain.domain, "zerossl_id": order.zerossl_id},
                    )
                    data = result
                    continue

            if not self._next_poll(deadline):
                LOG.info(
                    "等待 DNS 验证或签发达到本轮时限 %d 秒。订单状态为 %s，"
                    "将在下次运行继续",
                    self.settings.issuance_wait_seconds,
                    status,
                    extra={"domain": domain.domain, "zerossl_id": order.zerossl_id},
                )
                return None
            data = self.zerossl.get(order.zerossl_id)

    def _prepare_challenge(self, domain: Domain, order: Order, data: dict) -> Order:
        """先保存验证内容，再确保 DNSPod 上存在可用于本次订单的记录。"""
        if order.dns_name is None:
            name, target = self.zerossl.challenge(data, domain.domain)
            order = replace(order, dns_name=name, dns_target=target)
            self.database.save_order(order)
        self.database.check_connection()
        record_id, request_id = self.cloud.ensure_challenge(order)
        order = replace(order, dns_record_id=record_id)
        self.database.save_order(order)
        LOG.info(
            "DNSPod 验证 CNAME 已就绪",
            extra={
                "domain": domain.domain,
                "dns_name": order.dns_name,
                "record_id": record_id,
                "request_id": request_id or None,
            },
        )
        return order

    def _clear_challenge(self, domain: Domain, order: Order) -> Order:
        """清理本次订单拥有的 DNSPod 记录并提交清理进度。"""
        if order.dns_name is None:
            return order
        self.database.check_connection()
        request_ids = self.cloud.remove_challenge(order)
        order = replace(order, dns_name=None, dns_target=None, dns_record_id=None)
        self.database.save_order(order)
        LOG.info(
            "DNSPod 验证记录清理完成 deleted=%d",
            len(request_ids),
            extra={
                "domain": domain.domain,
                "zerossl_id": order.zerossl_id,
                "request_ids": [request_id for request_id in request_ids if request_id],
            },
        )
        return order

    def _bind_certificate(self, domain: Domain, cert_id: str) -> None:
        """提交 EdgeOne 绑定，以接口成功响应作为完成依据。"""
        self.database.check_connection()
        try:
            request_id = self.cloud.bind_certificate(domain, cert_id)
        except JobError as exc:
            if (
                exc.code == "ResourceUnavailable.CertNotFound"
                and not self.cloud.certificate_exists(cert_id)
            ):
                raise JobError(
                    "ModifyHostsCertificate", "CertificateNotFound", exc.request_id
                ) from None
            raise
        LOG.info(
            "TEO 绑定已提交",
            extra={
                "domain": domain.domain,
                "zone_id": domain.zone_id,
                "cert_id": cert_id,
                "request_id": request_id or None,
            },
        )

    def _next_poll(self, deadline: float) -> bool:
        """等待到下次轮询或截止时间，以单调时钟限制等待。"""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(remaining, self.settings.poll_interval_seconds))
        return time.monotonic() < deadline
