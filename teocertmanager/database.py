"""连接 MySQL 并保存任务的可恢复状态。"""

import hashlib
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import fields, replace
from datetime import UTC, datetime
from uuid import uuid4

import pymysql
from pymysql.connections import Connection
from pymysql.cursors import DictCursor

from .models import (
    CERTIFICATE_KEY_LENGTHS,
    Certificate,
    Domain,
    JobError,
    Order,
    Settings,
)


def connect() -> Connection:
    """只从环境变量读取 MySQL 连接参数。"""
    parameters = {
        name: os.environ.get(f"DB_{name}")
        for name in ("HOST", "NAME", "USER", "PASSWORD")
    }
    if (
        not all(parameters[name] for name in ("HOST", "NAME", "USER"))
        or parameters["PASSWORD"] is None
    ):
        raise JobError("连接数据库", "MissingDatabaseConfiguration")
    try:
        port = int(os.environ.get("DB_PORT", "3306"))
    except ValueError:
        raise JobError("连接数据库", "InvalidDatabasePort") from None
    if not 1 <= port <= 65535:
        raise JobError("连接数据库", "InvalidDatabasePort")

    ca_file = os.environ.get("DB_SSL_CA")
    return pymysql.connect(
        host=parameters["HOST"],
        port=port,
        database=parameters["NAME"],
        user=parameters["USER"],
        password=parameters["PASSWORD"],
        ssl_ca=ca_file,
        ssl_verify_cert=bool(ca_file),
        ssl_verify_identity=bool(ca_file),
        charset="utf8mb4",
        autocommit=True,
        cursorclass=DictCursor,
        connect_timeout=10,
        read_timeout=15,
        write_timeout=15,
    )


class Database:
    """用同一个连接持有任务锁并提交每个关键状态。"""

    def __init__(self, connection: Connection) -> None:
        """以实际数据库名生成长度符合 MySQL 限制的锁名。"""
        self.connection = connection
        with connection.cursor() as cursor:
            cursor.execute("SELECT DATABASE() AS name")
            name = cursor.fetchone()["name"]
        digest = hashlib.sha256(name.encode()).hexdigest()[:48]
        self.lock_name = f"teocertmanager:{digest}"

    def acquire_lock(self) -> bool:
        """立即尝试加锁，通过关闭数据库连接释放锁。"""
        with self.connection.cursor() as cursor:
            cursor.execute("SELECT GET_LOCK(%s, 0) AS acquired", (self.lock_name,))
            acquired = cursor.fetchone()["acquired"]
        if acquired is None:
            raise JobError("获取数据库会话锁", "LockUnavailable")
        return acquired == 1

    def check_connection(self) -> None:
        """修改云端资源前确认持锁连接仍然存活，断开时由下一次运行接手。"""
        self.connection.ping(reconnect=False)

    @contextmanager
    def _transaction(self) -> Iterator[DictCursor]:
        """原子提交涉及多条记录的状态变更。"""
        self.connection.begin()
        try:
            with self.connection.cursor() as cursor:
                yield cursor
            self.connection.commit()
        except BaseException:
            if self.connection.open:
                self.connection.rollback()
            raise

    def settings(self) -> Settings:
        """读取并验证运维录入的唯一一行任务配置。"""
        columns = ", ".join(field.name for field in fields(Settings))
        with self.connection.cursor() as cursor:
            cursor.execute(f"SELECT {columns} FROM job_settings WHERE id = 1")
            row = cursor.fetchone()
        if not row:
            raise JobError("读取任务配置", "MissingJobSettings")
        settings = Settings(**row)
        if not all(
            credential.strip()
            for credential in (
                settings.tencent_secret_id,
                settings.tencent_secret_key,
                settings.zerossl_api_key,
            )
        ):
            raise JobError("读取任务配置", "MissingProviderCredentials")
        allowed_lengths = CERTIFICATE_KEY_LENGTHS.get(settings.certificate_key_type, ())
        if settings.certificate_key_length not in allowed_lengths or (
            settings.certificate_validity_days not in (90, 200, 365)
        ):
            raise JobError("读取任务配置", "InvalidCertificateSettings")
        if not 0 < settings.renewal_threshold_min < settings.renewal_threshold_max < 1:
            raise JobError("读取任务配置", "InvalidRenewalThresholdRange")
        return settings

    def domains(self) -> list[Domain]:
        """按配置顺序读取待管理的域名。"""
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, zone_id, domain, dns_zone, current_cert_id "
                "FROM domains ORDER BY id"
            )
            return [Domain(**row) for row in cursor.fetchall()]

    def certificate(self, cert_id: str) -> Certificate:
        """读取指定证书，并把数据库的 UTC 时间映射为带时区的时间。"""
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT cert_id, common_name, issued_at, "
                "not_before, not_after, deleted_at "
                "FROM certificates WHERE cert_id = %s",
                (cert_id,),
            )
            row = cursor.fetchone()
        if row is None:
            raise JobError("读取证书历史", "MissingCertificate")
        for name in ("not_before", "not_after", "deleted_at", "issued_at"):
            if row[name] is not None:
                row[name] = row[name].replace(tzinfo=UTC)
        return Certificate(**row)

    def order(self, domain: Domain) -> Order | None:
        """读取该域名尚未完成的申请。"""
        columns = ", ".join(field.name for field in fields(Order))
        with self.connection.cursor() as cursor:
            cursor.execute(
                f"SELECT {columns} FROM issuance_orders WHERE domain_id = %s",
                (domain.id,),
            )
            row = cursor.fetchone()
        return Order(**row) if row else None

    def start_order(
        self, domain: Domain, days: int, private_key: bytes, csr: bytes
    ) -> Order:
        """先保存 CSR 和私钥，确保重试继续使用相同的证书材料。"""
        attempt_id = uuid4().hex
        with self.connection.cursor() as cursor:
            cursor.execute(
                """INSERT INTO issuance_orders (
                       domain_id, attempt_id, dns_zone, validity_days,
                       private_key_pem, csr_pem
                   )
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (domain.id, attempt_id, domain.dns_zone, days, private_key, csr),
            )
        return Order(domain.id, attempt_id, domain.dns_zone, days, private_key, csr)

    def save_order(self, order: Order) -> None:
        """保存获得的订单 ID、验证记录和验证状态。"""
        with self.connection.cursor() as cursor:
            cursor.execute(
                """UPDATE issuance_orders
                   SET zerossl_id = %s, dns_name = %s, dns_target = %s,
                       dns_record_id = %s, verified = %s
                   WHERE domain_id = %s AND attempt_id = %s""",
                (
                    order.zerossl_id,
                    order.dns_name,
                    order.dns_target,
                    order.dns_record_id,
                    order.verified,
                    order.domain_id,
                    order.attempt_id,
                ),
            )

    def save_upload(self, order: Order, certificate: Certificate) -> Order:
        """原子保存证书元数据和上传进度，然后清除数据库中的临时密钥。"""
        values = (
            order.zerossl_id,
            certificate.not_before,
            certificate.not_after,
            certificate.common_name,
        )
        with self._transaction() as cursor:
            cursor.execute(
                """INSERT INTO certificates (
                       cert_id, zerossl_id, not_before, not_after,
                       common_name, issued_at
                   )
                   VALUES (%s, %s, %s, %s, %s, UTC_TIMESTAMP(6))
                   ON DUPLICATE KEY UPDATE
                       zerossl_id = %s, not_before = %s, not_after = %s,
                       common_name = %s,
                       issued_at = COALESCE(issued_at, UTC_TIMESTAMP(6)),
                       deleted_at = NULL""",
                (certificate.cert_id, *values, *values),
            )
            cursor.execute(
                """UPDATE issuance_orders
                   SET uploaded_cert_id = %s, private_key_pem = NULL, csr_pem = NULL
                   WHERE domain_id = %s AND attempt_id = %s""",
                (certificate.cert_id, order.domain_id, order.attempt_id),
            )
            if cursor.rowcount != 1:
                raise JobError("保存已上传证书", "MissingIssuanceOrder")
        return replace(
            order,
            uploaded_cert_id=certificate.cert_id,
            private_key_pem=None,
            csr_pem=None,
        )

    def set_current(self, domain: Domain, cert_id: str) -> None:
        """EdgeOne 受理绑定后更新域名的当前证书。"""
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE domains SET current_cert_id = %s WHERE id = %s",
                (cert_id, domain.id),
            )

    def remove_order(self, order: Order) -> None:
        """删除已完成或已终止的申请状态。"""
        with self.connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM issuance_orders WHERE domain_id = %s AND attempt_id = %s",
                (order.domain_id, order.attempt_id),
            )

    def expired_certificates(self, now: datetime) -> list[tuple[str, str | None]]:
        """读取待清理证书的腾讯云 ID 和 ZeroSSL ID。"""
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT cert_id, zerossl_id FROM certificates "
                "WHERE deleted_at IS NULL AND not_after <= %s ORDER BY not_after",
                (now,),
            )
            return [(row["cert_id"], row["zerossl_id"]) for row in cursor.fetchall()]

    def mark_deleted(self, cert_id: str) -> None:
        """原子标记云端已删除证书并清空仍引用它的当前指针。"""
        with self._transaction() as cursor:
            cursor.execute(
                "UPDATE certificates SET deleted_at = UTC_TIMESTAMP(6) "
                "WHERE cert_id = %s",
                (cert_id,),
            )
            cursor.execute(
                "UPDATE domains SET current_cert_id = NULL WHERE current_cert_id = %s",
                (cert_id,),
            )
