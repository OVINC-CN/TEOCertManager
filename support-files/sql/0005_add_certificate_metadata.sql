-- 已有证书的申请域名和签发时间未知时保留 NULL。
ALTER TABLE certificates
    ADD COLUMN common_name VARCHAR(253) NULL AFTER zerossl_id,
    ADD COLUMN issued_at DATETIME(6) NULL AFTER common_name;
