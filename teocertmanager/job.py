"""编排一次证书同步、签发、部署和过期清理。"""

import logging
import re
import time
from dataclasses import replace
from datetime import UTC, datetime

from pymysql import MySQLError

from .database import Database
from .models import Certificate, Domain, JobError, Order, Settings
from .tencent import TencentCloud
from .zerossl import ZeroSSL, create_csr, normalize_dns

LOG = logging.getLogger(__name__)
DEPLOYING_STATUSES = {"processing", "applying"}
FAILED_DEPLOYMENT_STATUSES = {"failed", "issued"}


def error_details(error: Exception, stage: str) -> str:
    """格式化安全的错误摘要，避免记录原始异常或请求内容。"""
    if isinstance(error, JobError):
        return str(error)
    if isinstance(error, MySQLError) and error.args and isinstance(error.args[0], int):
        return f"stage={stage} code=MySQL{error.args[0]}"
    return f"stage={stage} code={type(error).__name__}"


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

    def run(self) -> int:
        """执行全部域名和证书清理，返回一次运行的退出码。"""
        domains = self.database.domains()
        LOG.info("已读取域名配置 count=%d", len(domains))
        complete = pending = domain_errors = deleted = cleanup_errors = 0
        for domain in domains:
            LOG.info(
                "开始处理域名 domain=%s zone_id=%s current_cert_id=%s",
                domain.domain,
                domain.zone_id,
                domain.current_cert_id or "-",
            )
            try:
                if self.process_domain(domain):
                    complete += 1
                else:
                    pending += 1
            except Exception as exc:
                domain_errors += 1
                LOG.error(
                    "域名处理失败 domain=%s zone_id=%s current_cert_id=%s %s",
                    domain.domain,
                    domain.zone_id,
                    domain.current_cert_id or "-",
                    error_details(exc, "处理域名"),
                )

        expired_ids = self.database.expired_certificate_ids(datetime.now(UTC))
        LOG.info("开始清理过期证书 count=%d", len(expired_ids))
        for cert_id in expired_ids:
            try:
                self.database.check_connection()
                was_deleted, request_id = self.cloud.delete_certificate(cert_id)
                self.database.mark_deleted(cert_id)
                deleted += 1
                LOG.info(
                    "%s cert_id=%s request_id=%s",
                    "过期证书已删除" if was_deleted else "过期证书已不存在",
                    cert_id,
                    request_id or "-",
                )
            except Exception as exc:
                cleanup_errors += 1
                LOG.error(
                    "过期证书删除失败 cert_id=%s %s",
                    cert_id,
                    error_details(exc, "清理过期证书"),
                )

        LOG.info(
            "任务汇总 complete=%d pending=%d domain_errors=%d "
            "deleted=%d cleanup_errors=%d",
            complete,
            pending,
            domain_errors,
            deleted,
            cleanup_errors,
        )
        return int(bool(domain_errors or cleanup_errors))

    def process_domain(self, domain: Domain) -> bool:
        """恢复进行中的订单，或根据当前证书的部署和有效期决定下一步。"""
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

        order = self.database.order(domain)
        if order:
            LOG.info(
                "继续处理证书申请 domain=%s zerossl_id=%s cert_id=%s",
                domain.domain,
                order.zerossl_id or "-",
                order.uploaded_cert_id or "-",
            )
            return self._process_order(domain, order)

        reason = "当前证书为空"
        if domain.current_cert_id is not None:
            threshold = self.settings.renewal_threshold
            certificate = self.database.certificate(domain.current_cert_id)
            if certificate.deleted_at is not None:
                reason = "当前证书已删除"
            else:
                status = self.cloud.host_certificate_status(domain, certificate.cert_id)
                if status != "deployed":
                    LOG.info(
                        "TEO 尚未部署当前证书 domain=%s cert_id=%s status=%s",
                        domain.domain,
                        certificate.cert_id,
                        status or "-",
                    )
                    try:
                        return self._ensure_binding(domain, certificate.cert_id, status)
                    except JobError as exc:
                        if exc.code == "CertificateNotFound":
                            self.database.mark_deleted(certificate.cert_id)
                            reason = "当前证书已不存在"
                        elif certificate.not_after <= datetime.now(UTC):
                            reason = "当前证书已过期且重绑失败"
                        else:
                            raise
                        LOG.error(
                            "重绑当前证书失败，转为补发 "
                            "domain=%s zone_id=%s cert_id=%s %s",
                            domain.domain,
                            domain.zone_id,
                            certificate.cert_id,
                            exc,
                        )
                elif certificate.needs_renewal(datetime.now(UTC), threshold):
                    reason = f"剩余有效期比例低于 {threshold.normalize():f}"
                else:
                    LOG.info(
                        "当前证书已部署且无需续签 domain=%s cert_id=%s",
                        domain.domain,
                        certificate.cert_id,
                    )
                    return True

        LOG.info(
            "开始签发证书 domain=%s reason=%s validity_days=%d curve=%s",
            domain.domain,
            reason,
            self.settings.certificate_validity_days,
            self.settings.certificate_curve,
        )
        private_key, csr = create_csr(domain.domain, self.settings.certificate_curve)
        order = self.database.start_order(
            domain, self.settings.certificate_validity_days, private_key, csr
        )
        return self._process_order(domain, order)

    def _process_order(self, domain: Domain, order: Order) -> bool:
        """先完成上传，再清理验证记录并部署腾讯云证书。"""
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
            status = self.cloud.host_certificate_status(domain, cert_id)
            deployed = self._ensure_binding(domain, cert_id, status)
        except JobError as exc:
            if exc.code == "CertificateNotFound":
                self.database.mark_deleted(cert_id)
                if cleanup_error is None:
                    self.database.remove_order(order)
            if cleanup_error is not None:
                LOG.error(
                    "DNS 验证记录清理失败 domain=%s zone_id=%s cert_id=%s %s",
                    domain.domain,
                    domain.zone_id,
                    cert_id,
                    cleanup_error,
                )
            raise JobError(
                exc.stage, exc.code, exc.request_id, cert_id=cert_id
            ) from None

        if deployed:
            self.database.set_current(domain, cert_id)
        if cleanup_error is not None:
            raise JobError(
                cleanup_error.stage,
                cleanup_error.code,
                cleanup_error.request_id,
                cert_id=cert_id,
            )
        if deployed:
            self.database.remove_order(order)
        return deployed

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
                "已创建 ZeroSSL 订单 domain=%s zerossl_id=%s",
                domain.domain,
                order.zerossl_id,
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
            "已下载并校验证书 domain=%s zerossl_id=%s", domain.domain, order.zerossl_id
        )
        self.database.check_connection()
        cert_id, request_id = self.cloud.upload_certificate(
            issued.fullchain, order.private_key_pem
        )
        order = self.database.save_upload(
            order, Certificate(cert_id, issued.not_before, issued.not_after)
        )
        LOG.info(
            "证书已上传 domain=%s cert_id=%s request_id=%s expires_at=%s",
            domain.domain,
            cert_id,
            request_id or "-",
            issued.not_after.isoformat(timespec="seconds"),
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
                    "ZeroSSL 订单状态 domain=%s zerossl_id=%s status=%s",
                    domain.domain,
                    order.zerossl_id,
                    status,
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
                        "ZeroSSL 已受理 DNS 验证 domain=%s zerossl_id=%s",
                        domain.domain,
                        order.zerossl_id,
                    )
                    data = result
                    continue

            if not self._next_poll(deadline):
                LOG.info(
                    "等待 DNS 验证或签发，将在下次运行继续 domain=%s zerossl_id=%s",
                    domain.domain,
                    order.zerossl_id,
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
            "DNSPod 验证 CNAME 已就绪 domain=%s dns_name=%s record_id=%s request_id=%s",
            domain.domain,
            order.dns_name,
            record_id or "-",
            request_id or "-",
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
            "DNSPod 验证记录清理完成 domain=%s zerossl_id=%s deleted=%d request_ids=%s",
            domain.domain,
            order.zerossl_id,
            len(request_ids),
            ",".join(filter(None, request_ids)) or "-",
        )
        return order

    def _ensure_binding(self, domain: Domain, cert_id: str, status: str | None) -> bool:
        """按需提交绑定并等待 EdgeOne 确认已部署。"""
        if status == "deployed":
            LOG.info(
                "TEO 证书已部署 domain=%s zone_id=%s cert_id=%s",
                domain.domain,
                domain.zone_id,
                cert_id,
            )
            return True

        if status not in DEPLOYING_STATUSES:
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
                "TEO 绑定已提交 domain=%s zone_id=%s cert_id=%s request_id=%s",
                domain.domain,
                domain.zone_id,
                cert_id,
                request_id or "-",
            )

        deadline = time.monotonic() + self.settings.deployment_wait_seconds
        while True:
            status = self.cloud.host_certificate_status(domain, cert_id)
            if status == "deployed":
                LOG.info(
                    "TEO 证书已部署 domain=%s zone_id=%s cert_id=%s",
                    domain.domain,
                    domain.zone_id,
                    cert_id,
                )
                return True
            if not self._next_poll(deadline):
                break
        if status in FAILED_DEPLOYMENT_STATUSES:
            raise JobError("确认 TEO 证书部署", f"Deployment.{status}")
        LOG.info(
            "等待 TEO 部署，将在下次运行继续 domain=%s zone_id=%s cert_id=%s",
            domain.domain,
            domain.zone_id,
            cert_id,
        )
        return False

    def _next_poll(self, deadline: float) -> bool:
        """等待到下次轮询或截止时间，以单调时钟限制等待。"""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(remaining, self.settings.poll_interval_seconds))
        return time.monotonic() < deadline
