"""验证证书生命周期、外部请求和日志格式的关键边界。"""

import io
import json
import logging
import os
import time
import unittest
import warnings
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from requests import Response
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
    "ECDSA",
    384,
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

        with (
            patch("teocertmanager.job.randint", side_effect=[35, 45]),
            self.assertLogs("teocertmanager.job", level="INFO") as logs,
        ):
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
        formatter = main.JsonFormatter()
        skipped = json.loads(formatter.format(logs.records[1]))
        started = json.loads(formatter.format(logs.records[-1]))
        self.assertEqual(skipped["cert_id"], certificate.cert_id)
        self.assertEqual(started["cert_id"], second.cert_id)
        self.assertIn(
            "当前证书无需续签，剩余有效期比例达到本轮续签阈值 35%", skipped["msg"]
        )
        self.assertIn("剩余有效期比例低于本轮续签阈值 45%", started["msg"])
        validity = (
            f"当前证书有效期为 {certificate.not_before.isoformat(timespec='seconds')}"
            f" 至 {certificate.not_after.isoformat(timespec='seconds')}"
        )
        self.assertIn(validity, skipped["msg"])
        self.assertIn(validity, started["msg"])

    def test_renewal_threshold_is_drawn_once_per_certificate_per_run(self):
        """同轮共用证书的域名使用相同阈值，下轮重新抽取。"""
        domain = replace(DOMAIN, current_cert_id=CERTIFICATE.cert_id)
        self.database.domains.return_value = [
            domain,
            replace(domain, id=2, domain="other.example.com"),
        ]
        self.database.expired_certificates.return_value = []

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
        self.database.expired_certificates.return_value = []
        self.cloud.acceleration_domain_exists.side_effect = [False, True]

        with self.assertLogs("teocertmanager.job", level="INFO") as logs:
            self.assertEqual(self.job.run(), 0)

        formatter = main.JsonFormatter()
        loaded = json.loads(formatter.format(logs.records[0]))
        self.assertEqual(loaded["msg"], "已读取域名配置 count=2")
        self.assertNotIn("count", loaded)
        skipped = json.loads(formatter.format(logs.records[1]))
        self.assertEqual(skipped["msg"], "跳过域名，EdgeOne 中不存在")
        self.assertEqual(skipped["domain"], DOMAIN.domain)
        self.assertEqual(skipped["zone_id"], DOMAIN.zone_id)
        started = json.loads(formatter.format(logs.records[2]))
        self.assertEqual(started["msg"], "开始处理域名")
        self.assertEqual(started["cert_id"], CERTIFICATE.cert_id)
        self.assertNotIn("current_cert_id", started)
        summary = json.loads(formatter.format(logs.records[-1]))
        self.assertEqual(
            summary["msg"],
            "任务汇总 complete=1 pending=0 skipped=1 domain_errors=0 "
            "deleted=0 cleanup_errors=0",
        )
        self.assertEqual(set(summary), {"time", "level", "msg"})
        self.database.order.assert_called_once_with(existing)
        self.database.start_order.assert_not_called()
        self.assertEqual(self.zerossl.mock_calls, [])

    def test_edgeone_lookup_failure_counts_as_domain_error(self):
        """查询失败计入域名错误，并阻止证书操作。"""
        self.database.domains.return_value = [
            replace(DOMAIN, current_cert_id=CERTIFICATE.cert_id)
        ]
        self.database.expired_certificates.return_value = []
        self.cloud.acceleration_domain_exists.side_effect = JobError(
            "DescribeAccelerationDomains",
            "UnauthorizedOperation.NoPermission",
            "request-test",
        )

        with self.assertLogs("teocertmanager.job", level="INFO") as logs:
            self.assertEqual(self.job.run(), 1)

        failure = json.loads(main.JsonFormatter().format(logs.records[1]))
        self.assertEqual(
            failure["msg"],
            "域名处理失败，DescribeAccelerationDomains（UnauthorizedOperation.NoPermission）"
            "，请求 ID request-test",
        )
        self.assertEqual(failure["domain"], DOMAIN.domain)
        self.assertEqual(failure["cert_id"], CERTIFICATE.cert_id)
        self.assertTrue(
            {"stage", "code", "request_id", "current_cert_id"}.isdisjoint(failure)
        )
        summary = logs.records[-1]
        self.assertIn("skipped=0 domain_errors=1", summary.getMessage())
        self.database.order.assert_not_called()
        self.database.start_order.assert_not_called()

    def test_binding_failure_logs_target_certificate(self):
        """更换证书时，绑定失败日志记录本次绑定的目标证书。"""
        self.database.domains.return_value = [
            replace(DOMAIN, current_cert_id="old-cert")
        ]
        self.database.expired_certificates.return_value = []
        self.database.order.return_value = Order(
            DOMAIN.id,
            "attempt",
            DOMAIN.dns_zone,
            90,
            uploaded_cert_id=CERTIFICATE.cert_id,
        )
        self.cloud.bind_certificate.side_effect = JobError(
            "ModifyHostsCertificate", "TemporaryFailure"
        )

        with self.assertLogs("teocertmanager.job", level="ERROR") as logs:
            self.assertEqual(self.job.run(), 1)

        (failure,) = logs.records
        self.assertEqual(failure.cert_id, CERTIFICATE.cert_id)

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

        with (
            patch.object(self.job, "_next_poll", return_value=False),
            self.assertLogs("teocertmanager.job", level="INFO") as logs,
        ):
            self.assertFalse(self.job.process_domain(DOMAIN))
        self.assertIn(
            f"本轮时限 {SETTINGS.issuance_wait_seconds} 秒。订单状态为 draft",
            logs.records[-1].getMessage(),
        )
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
        self.database.save_upload.assert_called_once()
        self.assertEqual(
            self.database.save_upload.call_args.args[1],
            replace(CERTIFICATE, common_name=DOMAIN.domain),
        )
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
        """域名、ZeroSSL 或腾讯云请求失败时继续清理后续证书。"""
        self.database.domains.return_value = [replace(DOMAIN, domain="invalid-domain")]
        self.database.expired_certificates.return_value = [
            ("revoke-failed", "zero-failed"),
            ("delete-failed", None),
            ("expired-delete", "zero-active"),
            ("expired-gone", None),
        ]
        self.zerossl.revoke_if_unexpired.side_effect = [
            JobError("吊销 ZeroSSL 证书", "revocation_failed"),
            True,
        ]
        self.cloud.delete_certificate.side_effect = [
            JobError("DeleteCertificate", "Failure"),
            (True, ""),
            (False, ""),
        ]

        cleanup = Mock()
        cleanup.attach_mock(self.zerossl.revoke_if_unexpired, "check_zerossl")
        cleanup.attach_mock(self.cloud.delete_certificate, "delete_certificate")
        cleanup.attach_mock(self.database.mark_deleted, "mark_deleted")
        with self.assertLogs("teocertmanager.job", level="ERROR") as logs:
            self.assertEqual(self.job.run(), 1)
        self.assertEqual(len(logs.output), 3)
        self.assertEqual(
            cleanup.mock_calls,
            [
                call.check_zerossl("zero-failed"),
                call.delete_certificate("delete-failed"),
                call.check_zerossl("zero-active"),
                call.delete_certificate("expired-delete"),
                call.mark_deleted("expired-delete"),
                call.delete_certificate("expired-gone"),
                call.mark_deleted("expired-gone"),
            ],
        )


class ClientAndLogTest(unittest.TestCase):
    """检查生成材料、云端请求参数及日志格式。"""

    @staticmethod
    def _response(body: str, status_code: int) -> Response:
        response = Response()
        response.status_code = status_code
        response.headers["Content-Type"] = "application/json"
        response.encoding = "utf-8"
        response._content = body.encode("utf-8")
        return response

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

    def test_supported_csrs_and_leaf_certificates(self):
        """验证三种 CSR，以及下载时使用订单私钥校验证书。"""
        zerossl = ZeroSSL(SETTINGS, Mock())
        other_key, _ = create_csr(DOMAIN.domain, "ECDSA", 384)
        for key_type, length, curve, signature_hash in (
            ("RSA", 4096, None, "sha256"),
            ("ECDSA", 384, "secp384r1", "sha384"),
            ("ECDSA", 512, "secp521r1", "sha512"),
        ):
            with self.subTest(key_type=key_type, length=length):
                key_pem, csr_pem = create_csr(DOMAIN.domain, key_type, length)
                csr = x509.load_pem_x509_csr(csr_pem)
                public_key = csr.public_key()
                if curve is None:
                    self.assertIsInstance(public_key, rsa.RSAPublicKey)
                    self.assertEqual(public_key.key_size, 4096)
                else:
                    self.assertIsInstance(public_key, ec.EllipticCurvePublicKey)
                    self.assertEqual(public_key.curve.name, curve)
                self.assertEqual(csr.signature_hash_algorithm.name, signature_hash)
                self.assertTrue(csr.is_signature_valid)
                key = serialization.load_pem_private_key(key_pem, password=None)
                certificate = (
                    x509.CertificateBuilder()
                    .subject_name(csr.subject)
                    .issuer_name(csr.subject)
                    .public_key(public_key)
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(CERTIFICATE.not_before)
                    .not_valid_after(CERTIFICATE.not_after)
                    .add_extension(csr.extensions[0].value, critical=False)
                    .sign(key, hashes.SHA384())
                )
                pem = certificate.public_bytes(serialization.Encoding.PEM).decode(
                    "ascii"
                )
                with patch.object(
                    zerossl,
                    "_request",
                    return_value={"certificate.crt": pem, "ca_bundle.crt": pem},
                ):
                    issued = zerossl.download("zero-id", DOMAIN.domain, key_pem)
                    self.assertEqual(issued.fullchain, pem + pem)
                    with self.assertRaisesRegex(JobError, "CertificateDomainMismatch"):
                        zerossl.download("zero-id", "other.example.com", key_pem)
                    with self.assertRaisesRegex(JobError, "CertificateKeyMismatch"):
                        zerossl.download("zero-id", DOMAIN.domain, other_key)

    def test_unsupported_certificate_key_settings(self):
        """读取配置和生成 CSR 均拒绝不支持的算法与长度组合。"""
        connection = MagicMock()
        cursor = connection.cursor.return_value.__enter__.return_value
        cursor.fetchone.return_value = {"name": "test"}
        database = Database(connection)
        for key_type, length in (
            ("RSA", 2048),
            ("RSA", 384),
            ("ECDSA", 521),
            ("ECDSA", 4096),
            ("1", 4096),
            ("rsa", 4096),
            ("RSA ", 4096),
        ):
            with self.subTest(key_type=key_type, length=length):
                cursor.fetchone.return_value = asdict(
                    replace(
                        SETTINGS,
                        certificate_key_type=key_type,
                        certificate_key_length=length,
                    )
                )
                with self.assertRaisesRegex(JobError, "InvalidCertificateSettings"):
                    database.settings()
                with self.assertRaisesRegex(JobError, "UnsupportedCertificateKey"):
                    create_csr(DOMAIN.domain, key_type, length)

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

    def test_zerossl_revokes_only_unexpired_issued_certificates(self):
        """根据 ZeroSSL 的状态及 UTC 到期时间决定是否调用吊销接口。"""
        for status, days, should_revoke in (
            ("issued", 1, True),
            ("issued", -1, False),
            ("expired", -1, False),
            ("revoked", 1, False),
        ):
            with self.subTest(status=status, days=days):
                expires = (NOW + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
                certificate = json.dumps({"status": status, "expires": expires})
                session = Mock()
                session.request.side_effect = [
                    self._response(certificate, 200),
                    self._response('{"success": 1}', 200),
                ]
                zerossl = ZeroSSL(SETTINGS, session)

                self.assertIs(zerossl.revoke_if_unexpired("zero-id"), should_revoke)
                url = "https://api.zerossl.com/certificates/zero-id"
                expected_requests = [("GET", url)]
                if should_revoke:
                    expected_requests.append(("POST", f"{url}/revoke"))
                self.assertEqual(
                    [request.args for request in session.request.call_args_list],
                    expected_requests,
                )

    def test_zerossl_requires_revocation_confirmation(self):
        """吊销接口未确认成功时让清理任务重试。"""
        expires = (NOW + timedelta(days=1)).isoformat()
        session = Mock()
        session.request.side_effect = [
            self._response(json.dumps({"status": "issued", "expires": expires}), 200),
            self._response("{}", 200),
        ]
        with self.assertRaisesRegex(JobError, "InvalidZeroSSLRevocationResponse"):
            ZeroSSL(SETTINGS, session).revoke_if_unexpired("zero-id")

    def test_zerossl_logs_success_and_invalid_response_bodies(self):
        """ZeroSSL 响应在业务解析前完整写入 msg。"""
        success_body = '{\n "status": "issued", "unknown": "值"\n}'
        error_body = "网关错误\n请稍后重试"
        session = Mock()
        session.request.side_effect = [
            self._response(success_body, 200),
            self._response(error_body, 502),
        ]
        zerossl = ZeroSSL(SETTINGS, session)
        with self.assertLogs("teocertmanager.zerossl", level="INFO") as logs:
            self.assertEqual(zerossl.get("zero-id")["status"], "issued")
            with self.assertRaisesRegex(JobError, "HTTP502"):
                zerossl.get("zero-id")

        session.request.assert_called_with(
            "GET",
            "https://api.zerossl.com/certificates/zero-id",
            headers={"Authorization": f"ApiKey {SETTINGS.zerossl_api_key}"},
            data=None,
            timeout=SETTINGS.http_timeout_seconds,
            allow_redirects=False,
        )

        formatter = main.JsonFormatter()
        success, error = [
            json.loads(formatter.format(record)) for record in logs.records
        ]
        self.assertEqual(success["msg"], success_body)
        self.assertEqual(success["path"], "/certificates/zero-id")
        self.assertEqual(success["method"], "GET")
        self.assertEqual(error["msg"], error_body)
        self.assertEqual(error["status_code"], 502)
        self.assertNotIn(SETTINGS.zerossl_api_key, formatter.format(logs.records[0]))

    def test_tencent_logs_response_before_sdk_processing(self):
        """保留 SDK 模型之外的字段和 SDK 转换成异常的响应体。"""
        edgeone_body = '{"Response":{"RequestId":"teo-id","FutureField":{"value":1}}}'
        ssl_body = (
            '{"Response":{"Error":{"Code":"FailedOperation.CertificateNotFound",'
            '"Message":"证书不存在"},"RequestId":"ssl-id"}}'
        )
        dns_body = "Gateway error\nPlease retry"
        cloud = TencentCloud(SETTINGS)
        with (
            patch.object(
                cloud.teo.request.conn,
                "request",
                return_value=self._response(edgeone_body, 200),
            ),
            patch.object(
                cloud.ssl.request.conn,
                "request",
                return_value=self._response(ssl_body, 200),
            ),
            patch.object(
                cloud.dns.request.conn,
                "request",
                return_value=self._response(dns_body, 502),
            ),
            self.assertLogs("teocertmanager.tencent", level="INFO") as logs,
        ):
            self.assertFalse(cloud.acceleration_domain_exists(DOMAIN))
            self.assertFalse(cloud.certificate_exists(CERTIFICATE.cert_id))
            with self.assertRaisesRegex(JobError, "ServerNetworkError"):
                cloud._dns_records(DOMAIN.dns_zone, "_test")

        formatter = main.JsonFormatter()
        responses = [json.loads(formatter.format(record)) for record in logs.records]
        self.assertEqual(
            [(r["service"], r["api"], r["status_code"], r["msg"]) for r in responses],
            [
                ("teo", "DescribeAccelerationDomains", 200, edgeone_body),
                ("ssl", "DescribeCertificate", 200, ssl_body),
                ("dnspod", "DescribeRecordList", 502, dns_body),
            ],
        )

    def test_json_formatter_and_redacted_failure(self):
        """验证容器时区、单行 JSON 及任务错误消息。"""
        formatter = main.JsonFormatter()
        message = "第一行\r\n第二行\u2028第三行"
        record = logging.LogRecord("test", logging.INFO, __file__, 1, message, (), None)
        try:
            for zone, offset in (("Asia/Shanghai", "+08:00"), ("UTC", "+00:00")):
                with patch.dict(os.environ, {"TZ": zone}):
                    time.tzset()
                    formatted = formatter.format(record)
                    self.assertEqual(len(formatted.splitlines()), 1)
                    entry = json.loads(formatted)
                    self.assertTrue(entry["time"].endswith(offset))
                    self.assertEqual(entry["level"], "INFO")
                    self.assertEqual(entry["msg"], message)
        finally:
            time.tzset()

        output = io.StringIO()

        def fail_to_connect():
            warnings.warn("测试运行时警告", RuntimeWarning, stacklevel=1)
            raise RuntimeError("hidden-secret\nsecond line")

        with (
            warnings.catch_warnings(),
            patch.object(logging, "_warnings_showwarning", None),
            patch.object(logging.getLogger(), "handlers", []),
            patch.object(main.sys, "stdout", output),
            patch.object(main, "connect", side_effect=fail_to_connect),
        ):
            warnings.simplefilter("always", RuntimeWarning)
            root = logging.getLogger()
            previous_level = root.level
            try:
                self.assertEqual(main.main(), 1)
            finally:
                root.setLevel(previous_level)
        logs = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(logs), 4)
        self.assertEqual(logs[1]["level"], "WARNING")
        self.assertIn("测试运行时警告", logs[1]["msg"])
        self.assertEqual(logs[2]["level"], "ERROR")
        self.assertEqual(logs[2]["msg"], "证书管理任务失败，连接数据库（RuntimeError）")
        self.assertTrue({"stage", "code"}.isdisjoint(logs[2]))
        self.assertEqual(logs[3]["msg"], "证书管理任务结束 exit_code=1")
        self.assertNotIn("exit_code", logs[3])
        self.assertNotIn("hidden-secret", output.getvalue())
