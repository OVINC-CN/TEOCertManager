"""使用腾讯云 SDK 管理 DNSPod、SSL 和 EdgeOne 资源。"""

import re

from tencentcloud.common.credential import Credential
from tencentcloud.common.exception.tencent_cloud_sdk_exception import (
    TencentCloudSDKException,
)
from tencentcloud.common.profile.client_profile import ClientProfile
from tencentcloud.common.profile.http_profile import HttpProfile
from tencentcloud.dnspod.v20210323 import dnspod_client
from tencentcloud.dnspod.v20210323 import models as dns
from tencentcloud.ssl.v20191205 import models as ssl
from tencentcloud.ssl.v20191205 import ssl_client
from tencentcloud.teo.v20220901 import models as teo
from tencentcloud.teo.v20220901 import teo_client

from .models import Domain, JobError, Order, Settings
from .zerossl import normalize_dns

_CERTIFICATE_NOT_FOUND = "FailedOperation.CertificateNotFound"
_DNS_RECORD_NOT_FOUND = "InvalidParameter.RecordIdInvalid"


def _call(method, request):
    """统一转换 SDK 错误，禁止原始错误文本进入任务日志。"""
    try:
        return method(request)
    except TencentCloudSDKException as exc:
        operation = type(request).__name__.removesuffix("Request")
        raise JobError(operation, exc.get_code(), exc.get_request_id()) from None


class TencentCloud:
    """使用同一组数据库凭据访问三种腾讯云产品。"""

    def __init__(self, settings: Settings) -> None:
        """配置全球服务客户端及单次请求的超时。"""
        credentials = Credential(
            settings.tencent_secret_id,
            settings.tencent_secret_key,
            settings.tencent_session_token or None,
        )
        profile = ClientProfile(
            httpProfile=HttpProfile(reqTimeout=settings.http_timeout_seconds)
        )
        self.dns = dnspod_client.DnspodClient(credentials, "", profile)
        self.ssl = ssl_client.SslClient(credentials, "", profile)
        self.teo = teo_client.TeoClient(credentials, "", profile)

    @staticmethod
    def _dns_parameters(order: Order) -> tuple[str, str, str, str]:
        """确认验证主机名属于配置的托管域，并转换为相对主机记录。"""
        zone = normalize_dns(order.dns_zone)
        hostname = order.dns_name or ""
        target = order.dns_target or ""
        if (
            not hostname.startswith("_")
            or not hostname.endswith(f".{zone}")
            or len(hostname) > 253
            or len(target) > 253
            or not re.fullmatch(r"[a-z0-9_.-]+", hostname)
            or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", target)
        ):
            raise JobError("校验 DNSPod 验证记录", "CnameOutsideDnsZoneOrInvalid")
        return (
            zone,
            hostname.removesuffix(f".{zone}"),
            target,
            f"teocertmanager:{order.attempt_id}",
        )

    def _dns_records(self, zone: str, name: str) -> list[dns.RecordListItem]:
        """按照准确的主机记录查询现有 DNS 记录。"""
        request = dns.DescribeRecordListRequest()
        request.Domain = zone
        request.SubDomain = name
        request.ErrorOnEmpty = "no"
        request.Limit = 3000
        response = _call(self.dns.DescribeRecordList, request)
        return [
            record
            for record in (response.RecordList or [])
            if normalize_dns(record.Name) == name
        ]

    def _dns_record(self, zone: str, record_id: int) -> dns.RecordInfo | None:
        """按已保存的 ID 查询记录，避免依赖刚创建时可能滞后的列表索引。"""
        request = dns.DescribeRecordRequest()
        request.Domain = zone
        request.RecordId = record_id
        try:
            return _call(self.dns.DescribeRecord, request).RecordInfo
        except JobError as exc:
            if exc.code == _DNS_RECORD_NOT_FOUND:
                return None
            raise

    def ensure_challenge(self, order: Order) -> tuple[int | None, str]:
        """复用完全相同的 CNAME，遇到冲突时保留用户已有解析。"""
        zone, name, target, remark = self._dns_parameters(order)
        records = self._dns_records(zone, name)
        for record in records:
            if (
                record.Type == "CNAME"
                and record.Status == "ENABLE"
                and record.LineId == "0"
                and normalize_dns(record.Value) == target
            ):
                return (record.RecordId if record.Remark == remark else None), ""
        if records:
            raise JobError("创建 DNSPod 验证记录", "DnsRecordConflict")
        if order.dns_record_id is not None:
            record = self._dns_record(zone, order.dns_record_id)
            if record and normalize_dns(record.SubDomain) == name:
                if (
                    record.RecordType != "CNAME"
                    or record.Enabled != 1
                    or record.RecordLineId != "0"
                    or normalize_dns(record.Value) != target
                ):
                    raise JobError("创建 DNSPod 验证记录", "DnsRecordConflict")
                return (record.Id if record.Remark == remark else None), ""

        request = dns.CreateRecordRequest()
        request.Domain = zone
        request.SubDomain = name
        request.RecordType = "CNAME"
        request.RecordLine = "默认"
        request.RecordLineId = "0"
        request.Value = f"{target}."
        request.Remark = remark
        result = _call(self.dns.CreateRecord, request)
        if not result.RecordId:
            raise JobError("CreateRecord", "MissingDnsRecordId", result.RequestId)
        return result.RecordId, result.RequestId

    def remove_challenge(self, order: Order) -> list[str]:
        """只删除名称、值和订单备注都匹配的验证记录。"""
        zone, name, target, remark = self._dns_parameters(order)
        records = self._dns_records(zone, name)
        record_ids = {
            record.RecordId
            for record in records
            if record.Type == "CNAME"
            and record.Remark == remark
            and normalize_dns(record.Value) == target
        }
        if order.dns_record_id is not None and all(
            record.RecordId != order.dns_record_id for record in records
        ):
            record = self._dns_record(zone, order.dns_record_id)
            if (
                record
                and record.RecordType == "CNAME"
                and record.Remark == remark
                and normalize_dns(record.SubDomain) == name
                and normalize_dns(record.Value) == target
            ):
                record_ids.add(record.Id)
        request_ids = []
        for record_id in sorted(record_ids):
            request = dns.DeleteRecordRequest()
            request.Domain = zone
            request.RecordId = record_id
            try:
                response = _call(self.dns.DeleteRecord, request)
            except JobError as exc:
                if exc.code != _DNS_RECORD_NOT_FOUND:
                    raise
            else:
                request_ids.append(response.RequestId)
        return request_ids

    def upload_certificate(self, fullchain: str, private_key: bytes) -> tuple[str, str]:
        """上传服务器证书和私钥，复用相同证书已存在的腾讯云 ID。"""
        request = ssl.UploadCertificateRequest()
        request.CertificatePublicKey = fullchain
        request.CertificatePrivateKey = private_key.decode("ascii")
        request.CertificateType = "SVR"
        request.Repeatable = False
        response = _call(self.ssl.UploadCertificate, request)
        cert_id = response.CertificateId or response.RepeatCertId
        if not cert_id:
            raise JobError(
                "UploadCertificate", "MissingCertificateId", response.RequestId
            )
        return cert_id, response.RequestId

    def certificate_exists(self, cert_id: str) -> bool:
        """在 TEO 报告证书不可用时，向证书中心确认该 ID 是否不存在。"""
        request = ssl.DescribeCertificateRequest()
        request.CertificateId = cert_id
        try:
            _call(self.ssl.DescribeCertificate, request)
        except JobError as exc:
            if exc.code == _CERTIFICATE_NOT_FOUND:
                return False
            raise
        return True

    def delete_certificate(self, cert_id: str) -> tuple[bool, str]:
        """直接删除数据库中的过期证书，云端已不存在也视为清理完成。"""
        request = ssl.DeleteCertificateRequest()
        request.CertificateId = cert_id
        request.IsCheckResource = False
        try:
            response = _call(self.ssl.DeleteCertificate, request)
        except JobError as exc:
            if exc.code == _CERTIFICATE_NOT_FOUND:
                return False, exc.request_id
            raise
        if not response.DeleteResult:
            raise JobError("DeleteCertificate", "DeleteResultFalse", response.RequestId)
        return True, response.RequestId

    def host_certificate_status(self, domain: Domain, cert_id: str) -> str | None:
        """获取指定加速域名上指定证书的部署状态。"""
        request = teo.DescribeAccelerationDomainsRequest()
        request.ZoneId = domain.zone_id
        domain_filter = teo.AdvancedFilter()
        domain_filter.Name = "domain-name"
        domain_filter.Values = [domain.domain]
        domain_filter.Fuzzy = False
        request.Filters = [domain_filter]
        response = _call(self.teo.DescribeAccelerationDomains, request)
        for host in response.AccelerationDomains or []:
            if normalize_dns(host.DomainName) == domain.domain:
                server_certificates = (
                    host.Certificate.List if host.Certificate else None
                )
                for certificate in server_certificates or []:
                    if certificate.CertId == cert_id:
                        status = certificate.Status
                        if status not in (
                            None,
                            "deployed",
                            "processing",
                            "applying",
                            "failed",
                            "issued",
                        ):
                            raise JobError(
                                "DescribeAccelerationDomains",
                                "UnexpectedDeploymentStatus",
                                response.RequestId,
                            )
                        return status
                return None
        raise JobError(
            "DescribeAccelerationDomains", "HostNotFound", response.RequestId
        )

    def bind_certificate(self, domain: Domain, cert_id: str) -> str:
        """将腾讯云托管证书设置为单个 EdgeOne 域名的服务端证书。"""
        request = teo.ModifyHostsCertificateRequest()
        request.ZoneId = domain.zone_id
        request.Hosts = [domain.domain]
        request.Mode = "sslcert"
        certificate = teo.ServerCertInfo()
        certificate.CertId = cert_id
        request.ServerCertInfo = [certificate]
        return _call(self.teo.ModifyHostsCertificate, request).RequestId
