-- 由运维在选定的 MySQL 数据库内执行，运行账号只需要读写表的权限。
CREATE TABLE job_settings (
    id TINYINT UNSIGNED NOT NULL DEFAULT 1 PRIMARY KEY,
    tencent_secret_id VARCHAR(128) NOT NULL,
    tencent_secret_key VARCHAR(256) NOT NULL,
    tencent_session_token TEXT NULL,
    zerossl_api_key VARCHAR(256) NOT NULL,
    certificate_curve VARCHAR(16) NOT NULL DEFAULT 'secp384r1',
    certificate_validity_days SMALLINT UNSIGNED NOT NULL DEFAULT 90,
    http_timeout_seconds SMALLINT UNSIGNED NOT NULL DEFAULT 15,
    poll_interval_seconds SMALLINT UNSIGNED NOT NULL DEFAULT 5,
    issuance_wait_seconds SMALLINT UNSIGNED NOT NULL DEFAULT 90,
    deployment_wait_seconds SMALLINT UNSIGNED NOT NULL DEFAULT 60,
    CHECK (id = 1),
    CHECK (certificate_curve = 'secp384r1'),
    CHECK (certificate_validity_days IN (90, 200, 365)),
    CHECK (http_timeout_seconds > 0 AND poll_interval_seconds > 0),
    CHECK (issuance_wait_seconds >= poll_interval_seconds),
    CHECK (deployment_wait_seconds >= poll_interval_seconds)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 有效期和删除时间统一保存为 UTC。历史证书可以由运维导入。
CREATE TABLE certificates (
    cert_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
    zerossl_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    not_before DATETIME(6) NOT NULL,
    not_after DATETIME(6) NOT NULL,
    deleted_at DATETIME(6) NULL,
    INDEX idx_certificates_expiration (deleted_at, not_after),
    CHECK (not_after > not_before)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE domains (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    zone_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    domain VARCHAR(253) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
    dns_zone VARCHAR(253) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
    current_cert_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL DEFAULT NULL,
    UNIQUE KEY uq_domains_zone_domain (zone_id, domain),
    FOREIGN KEY (current_cert_id) REFERENCES certificates (cert_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 每个域名最多有一笔进行中的申请，保存外部调用之间的恢复状态。
CREATE TABLE issuance_orders (
    domain_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
    attempt_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    dns_zone VARCHAR(253) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
    validity_days SMALLINT UNSIGNED NOT NULL,
    private_key_pem BLOB NULL,
    csr_pem BLOB NULL,
    zerossl_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    dns_name VARCHAR(253) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
    dns_target VARCHAR(253) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
    dns_record_id BIGINT UNSIGNED NULL,
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    uploaded_cert_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    FOREIGN KEY (domain_id) REFERENCES domains (id),
    FOREIGN KEY (uploaded_cert_id) REFERENCES certificates (cert_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
