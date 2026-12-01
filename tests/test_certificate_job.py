"""验证证书生命周期、外部请求和日志格式的关键边界。"""

import io
import logging
import os
import time
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from tencentcloud.common.exception.tencent_cloud_sdk_exception import (
    TencentCloudSDKException,
)

import main
from teocertmanager.database import Database
from teocertmanager.job import CertificateJob
from teocertmanager.models import Certificate, Domain, JobError, Order, Settings
from teocertmanager.tencent import TencentCloud
from teocertmanager.zerossl import IssuedCertificate, ZeroSSL, create_csr

DOMAIN = Domain(1, "zone-test", "www.example.com", "example.com", None)
SETTINGS = Settings(
    "test-ak",
    "test-sk",
    None,
    "test-key",
    "secp384r1",
    90,
    15,
    1,
    2,
    renewal_threshold_min=Decimal("0.30"),
    renewal_threshold_max=Decimal("0.50"),
)
NOW = datetime.now(UTC)
CERTIFICATE = Certificate(
    "cert-test", NOW - timedelta(minutes=1), NOW + timedelta(days=90)
)


class CertificateJobTest(unittest.TestCase):
    """在模拟云服务上检查任务决策和失败恢复。"""

    def setUp(self):
        """为每个用例创建独立的客户端和任务。"""
        self.database = Mock(spec=Database)
        self.cloud = Mock(spec=TencentCloud)
        self.zerossl = Mock(spec=ZeroSSL)
        self.job = CertificateJob(self.database, SETTINGS, self.zerossl, self.cloud)
        self.database.order.return_value = None
        self.database.certificate.return_value = CERTIFICATE
        self.cloud.acceleration_domain_exists.return_value = True

    def test_renewal_boundary(self):
        """剩余时间恰好在 50% 或 30% 的边界时跳过续签。"""
        for threshold, remaining_days in (
            (SETTINGS.renewal_threshold_max, 50),
            (SETTINGS.renewal_threshold_min, 30),
        ):
            with self.subTest(threshold=threshold):
                expires = NOW + timedelta(days=remaining_days)
                certificate = Certificate(
                    "cert-boundary", expires - timedelta(days=100), expires
                )
                self.assertFalse(certificate.needs_renewal(NOW, threshold))
                self.assertTrue(
                    certificate.needs_renewal(
                        NOW + timedelta(microseconds=1), threshold
                    )
                )

    def test_renewal_uses_certificate_threshold(self):
        """有效期相同的证书按各自阈值续签。"""
        domain = replace(DOMAIN, current_cert_id=CERTIFICATE.cert_id)
        certificate = replace(
            CERTIFICATE,
            not_before=NOW - timedelta(days=60),
            not_after=NOW + timedelta(days=40),
        )
        self.database.certificate.return_value = certificate

        with patch("teocertmanager.job.randint", side_effect=[35, 45]):
            self.assertTrue(self.job.process_domain(domain))
            self.database.start_order.assert_not_called()

            second = replace(certificate, cert_id="cert-second")
            self.database.certificate.return_value = second
            with patch.object(self.job, "_process_order", return_value=False):
                self.assertFalse(
                    self.job.process_domain(
                        replace(domain, current_cert_id=second.cert_id)
                    )
                )
        self.database.start_order.assert_called_once()

    def test_renewal_threshold_is_drawn_once_per_certificate_per_run(self):
        """同轮共用证书的域名使用相同阈值，下轮重新抽取。"""
        domain = replace(DOMAIN, current_cert_id=CERTIFICATE.cert_id)
        self.database.domains.return_value = [
            domain,
            replace(domain, id=2, domain="other.example.com"),
        ]
        self.database.expired_certificate_ids.return_value = []

        with patch("teocertmanager.job.randint", side_effect=[30, 50]) as draw:
            self.assertEqual(self.job.run(), 0)
            draw.assert_called_once_with(30, 50)
            self.assertEqual(self.job.run(), 0)
        self.assertEqual(draw.call_count, 2)
        self.database.start_order.assert_not_called()

    def test_current_certificate_uses_local_record(self):
        """确认域名已接入后，按数据库中的证书有效期判断是否续签。"""
        domain = replace(DOMAIN, current_cert_id=CERTIFICATE.cert_id)

        self.assertTrue(self.job.process_domain(domain))
        self.cloud.acceleration_domain_exists.assert_called_once_with(domain)
        self.cloud.certificate_exists.assert_not_called()
        self.cloud.bind_certificate.assert_not_called()
        self.database.start_order.assert_not_called()

    def test_missing_edgeone_domain_skips_orders_and_continues(self):
        """跳过缺失域名，其他域名仍可处理，汇总中记录跳过次数。"""
        existing = replace(
            DOMAIN,
            id=2,
            domain="other.example.com",
            current_cert_id=CERTIFICATE.cert_id,
        )
        self.database.domains.return_value = [DOMAIN, existing]
        self.database.expired_certificate_ids.return_value = []
        self.cloud.acceleration_domain_exists.side_effect = [False, True]

        with self.assertLogs("teocertmanager.job", level="INFO") as logs:
            self.assertEqual(self.job.run(), 0)

        self.assertIn(
            f"跳过域名，EdgeOne 中不存在 domain={DOMAIN.domain} "
            f"zone_id={DOMAIN.zone_id}",
            "\n".join(logs.output),
        )
        self.assertIn("complete=1 pending=0 skipped=1 domain_errors=0", logs.output[-1])
        self.database.order.assert_called_once_with(existing)
        self.database.start_order.assert_not_called()
        self.assertEqual(self.zerossl.mock_calls, [])

    def test_edgeone_lookup_failure_counts_as_domain_error(self):
        """查询失败计入域名错误，并阻止证书操作。"""
        self.database.domains.return_value = [DOMAIN]
        self.database.expired_certificate_ids.return_value = []
        self.cloud.acceleration_domain_exists.side_effect = JobError(
            "DescribeAccelerationDomains", "UnauthorizedOperation.NoPermission"
        )

        with self.assertLogs("teocertmanager.job", level="INFO") as logs:
            self.assertEqual(self.job.run(), 1)

        self.assertIn("stage=DescribeAccelerationDomains", "\n".join(logs.output))
        self.assertIn("skipped=0 domain_errors=1", logs.output[-1])
        self.database.order.assert_not_called()
        self.database.start_order.assert_not_called()

    def test_resume_existing_order_when_dns_is_pending(self):
        """DNS 尚未生效时保留签发订单，下一次直接查询已有订单。"""
        self.database.order.return_value = Order(
            DOMAIN.id,
            "attempt",
            DOMAIN.dns_zone,
            200,
            b"private",
            b"csr",
            "zero-id",
            "_test.www.example.com",
            "target.sectigo.com",
            12,
        )
        self.zerossl.get.return_value = {"status": "draft"}
        self.zerossl.verify.return_value = None
        self.cloud.ensure_challenge.return_value = (12, "")

        with patch.object(self.job, "_next_poll", return_value=False):
            self.assertFalse(self.job.process_domain(DOMAIN))
        self.zerossl.get.assert_called_once_with("zero-id")
        self.zerossl.create.assert_not_called()
        self.database.remove_order.assert_not_called()

    def test_restart_after_upload_and_failed_binding(self):
        """绑定失败后复用已上传证书，提交成功即更新当前引用。"""
        self.database.start_order.side_effect = lambda domain, days, key, csr: Order(
            domain.id,
            "attempt",
            domain.dns_zone,
            days,
            key,
            csr,
        )
        self.database.save_upload.side_effect = lambda order, certificate: replace(
            order,
            uploaded_cert_id=certificate.cert_id,
            private_key_pem=None,
            csr_pem=None,
        )
        self.zerossl.create.return_value = {"id": "zero-id", "status": "draft"}
        self.zerossl.challenge.return_value = (
            "_test.www.example.com",
            "target.sectigo.com",
        )
        self.zerossl.verify.return_value = {"status": "issued"}
        self.zerossl.download.return_value = IssuedCertificate(
            "fullchain", CERTIFICATE.not_before, CERTIFICATE.not_after
        )
        self.cloud.ensure_challenge.return_value = (12, "request-create")
        self.cloud.remove_challenge.return_value = ["request-delete"]
        self.cloud.upload_certificate.return_value = (
            CERTIFICATE.cert_id,
            "request-upload",
        )
        self.cloud.bind_certificate.side_effect = JobError(
            "ModifyHostsCertificate", "TemporaryFailure", "request-bind"
        )

        with self.assertRaisesRegex(JobError, "cert_id=cert-test"):
            self.job.process_domain(DOMAIN)
        self.database.set_current.assert_not_called()
        self.database.remove_order.assert_not_called()
        self.database.order.return_value = self.database.save_order.call_args.args[0]
        self.assertIsNone(self.database.order.return_value.private_key_pem)
        self.cloud.bind_certificate.side_effect = None
        self.cloud.bind_certificate.return_value = "request-retry"

        with patch.object(self.job, "_next_poll") as poll:
            self.assertTrue(self.job.process_domain(DOMAIN))
        poll.assert_not_called()
        self.assertEqual(self.cloud.bind_certificate.call_count, 2)
        self.zerossl.create.assert_called_once()
        self.cloud.upload_certificate.assert_called_once()
        self.cloud.remove_challenge.assert_called_once()
        self.database.set_current.assert_called_once_with(DOMAIN, CERTIFICATE.cert_id)
        self.database.remove_order.assert_called_once()

    def test_retry_dns_cleanup_after_successful_binding(self):
        """绑定受理后保留清理进度，重试时复用已保存的当前证书。"""
        self.database.order.return_value = Order(
            DOMAIN.id,
            "attempt",
            DOMAIN.dns_zone,
            90,
            dns_name="_test.www.example.com",
            dns_target="target.sectigo.com",
            dns_record_id=12,
            uploaded_cert_id=CERTIFICATE.cert_id,
        )
        self.cloud.remove_challenge.side_effect = [
            JobError("DeleteRecord", "TemporaryFailure"),
            ["request-delete"],
        ]
        self.cloud.bind_certificate.return_value = "request-bind"

        with self.assertRaisesRegex(JobError, "stage=DeleteRecord"):
            self.job.process_domain(DOMAIN)
        self.database.set_current.assert_called_once_with(DOMAIN, CERTIFICATE.cert_id)
        self.database.remove_order.assert_not_called()

        domain = replace(DOMAIN, current_cert_id=CERTIFICATE.cert_id)
        self.assertTrue(self.job.process_domain(domain))
        self.cloud.bind_certificate.assert_called_once_with(DOMAIN, CERTIFICATE.cert_id)
        self.database.set_current.assert_called_once()
        self.database.remove_order.assert_called_once()

    def test_cleanup_continues_after_failures(self):
        """域名失败和单个过期证书删除失败都不会跳过后续清理。"""
        self.database.domains.return_value = [replace(DOMAIN, domain="invalid-domain")]
        self.database.expired_certificate_ids.return_value = [
            "expired-failed",
            "expired-delete",
            "expired-gone",
        ]
        self.cloud.delete_certificate.side_effect = [
            JobError("DeleteCertificate", "Failure"),
            (True, ""),
            (False, ""),
        ]

        with self.assertLogs("teocertmanager.job", level="ERROR") as logs:
            self.assertEqual(self.job.run(), 1)
        self.assertEqual(len(logs.output), 2)
        self.assertEqual(
            [call.args[0] for call in self.database.mark_deleted.call_args_list],
            ["expired-delete", "expired-gone"],
        )


class ClientAndLogTest(unittest.TestCase):
    """检查生成材料、云端请求参数及日志脱敏。"""

    def test_lookup_edgeone_domain_uses_exact_name_within_zone(self):
        """精确查询域名，空列表、泛域名和站点缺失都不算命中。"""
        cloud = TencentCloud(SETTINGS)
        cloud.teo = Mock()
        cloud.teo.DescribeAccelerationDomains.side_effect = [
            SimpleNamespace(AccelerationDomains=None),
            SimpleNamespace(
                AccelerationDomains=[SimpleNamespace(DomainName="*.example.com")]
            ),
            SimpleNamespace(
                AccelerationDomains=[SimpleNamespace(DomainName="WWW.EXAMPLE.COM.")]
            ),
            TencentCloudSDKException("ResourceNotFound", "missing zone"),
            TencentCloudSDKException("UnauthorizedOperation.NoPermission", "denied"),
        ]

        self.assertFalse(cloud.acceleration_domain_exists(DOMAIN))
        self.assertFalse(cloud.acceleration_domain_exists(DOMAIN))
        self.assertTrue(cloud.acceleration_domain_exists(DOMAIN))
        self.assertFalse(cloud.acceleration_domain_exists(DOMAIN))
        with self.assertRaisesRegex(JobError, "UnauthorizedOperation.NoPermission"):
            cloud.acceleration_domain_exists(DOMAIN)

        request = cloud.teo.DescribeAccelerationDomains.call_args.args[0]
        self.assertEqual(request.ZoneId, DOMAIN.zone_id)
        (name_filter,) = request.Filters
        self.assertEqual(name_filter.Name, "domain-name")
        self.assertEqual(name_filter.Values, [DOMAIN.domain])
        self.assertIs(name_filter.Fuzzy, False)

    def test_p384_csr_and_leaf_certificate(self):
        """用真实签名材料检查 CSR 和下载证书的 P-384 公钥。"""
        key_pem, csr_pem = create_csr(DOMAIN.domain, "secp384r1")
        csr = x509.load_pem_x509_csr(csr_pem)
        self.assertEqual(csr.public_key().curve.name, "secp384r1")
        self.assertEqual(csr.signature_hash_algorithm.name, "sha384")
        self.assertTrue(csr.is_signature_valid)
        key = serialization.load_pem_private_key(key_pem, password=None)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(csr.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(CERTIFICATE.not_before)
            .not_valid_after(CERTIFICATE.not_after)
            .add_extension(csr.extensions[0].value, critical=False)
            .sign(key, hashes.SHA384())
        )
        pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
        zerossl = ZeroSSL(SETTINGS, Mock())
        with patch.object(
            zerossl,
            "_request",
            return_value={"certificate.crt": pem, "ca_bundle.crt": pem},
        ):
            self.assertEqual(
                zerossl.download("zero-id", DOMAIN.domain, key_pem).fullchain, pem + pem
            )
            with self.assertRaisesRegex(JobError, "CertificateDomainMismatch"):
                zerossl.download("zero-id", "other.example.com", key_pem)

    def test_does_not_delete_preexisting_dns_record(self):
        """验证借用的 DNS 记录在签发后保留。"""
        cloud = TencentCloud(SETTINGS)
        cloud.dns = Mock()
        cloud.dns.DescribeRecordList.return_value = SimpleNamespace(
            RecordList=[
                SimpleNamespace(
                    Name="_test.www",
                    Type="CNAME",
                    Status="ENABLE",
                    LineId="0",
                    Value="target.sectigo.com.",
                    Remark="运维配置",
                    RecordId=72,
                )
            ]
        )
        order = Order(
            DOMAIN.id,
            "attempt",
            DOMAIN.dns_zone,
            90,
            dns_name="_test.www.example.com",
            dns_target="target.sectigo.com",
        )
        self.assertEqual(cloud.ensure_challenge(order), (None, ""))
        self.assertEqual(cloud.remove_challenge(order), [])
        cloud.dns.CreateRecord.assert_not_called()
        cloud.dns.DeleteRecord.assert_not_called()

    def test_delete_without_checking_resources(self):
        """检查证书清理调用关闭关联资源检查。"""
        cloud = TencentCloud(SETTINGS)
        cloud.ssl = Mock()
        cloud.ssl.DeleteCertificate.return_value = SimpleNamespace(
            DeleteResult=True, RequestId="request-delete"
        )
        self.assertEqual(
            cloud.delete_certificate(CERTIFICATE.cert_id), (True, "request-delete")
        )
        request = cloud.ssl.DeleteCertificate.call_args.args[0]
        self.assertEqual(request.CertificateId, CERTIFICATE.cert_id)
        self.assertIs(request.IsCheckResource, False)

    def test_single_line_formatter_and_redacted_failure(self):
        """验证容器时区、INFO/ERROR 格式及原始错误不泄漏。"""
        formatter = main.SingleLineFormatter("%(asctime)s %(levelname)s %(message)s")
        record = logging.LogRecord(
            "test", logging.INFO, __file__, 1, "第一行\n第二行", (), None
        )
        try:
            for zone, offset in (("Asia/Shanghai", "+08:00"), ("UTC", "+00:00")):
                with patch.dict(os.environ, {"TZ": zone}):
                    time.tzset()
                    self.assertTrue(
                        formatter.format(record).endswith(
                            f"{offset} INFO 第一行\\n第二行"
                        )
                    )
        finally:
            time.tzset()

        output = io.StringIO()
        with patch.object(main.sys, "stdout", output):
            with patch.object(
                main, "connect", side_effect=RuntimeError("hidden-secret\nsecond line")
            ):
                self.assertEqual(main.main(), 1)
        logs = output.getvalue().splitlines()
        self.assertEqual(len(logs), 3)
        self.assertIn(" ERROR ", logs[1])
        self.assertNotIn("hidden-secret", output.getvalue())
