-- 现有 P-384 配置迁移为 ECDSA 384。
ALTER TABLE job_settings
    ADD COLUMN certificate_key_type VARCHAR(5) CHARACTER SET ascii NOT NULL DEFAULT 'ECDSA'
        AFTER zerossl_api_key,
    ADD COLUMN certificate_key_length SMALLINT UNSIGNED NOT NULL DEFAULT 384
        AFTER certificate_key_type,
    DROP CHECK job_settings_chk_2,
    DROP COLUMN certificate_curve,
    ADD CONSTRAINT chk_job_settings_certificate_key CHECK (
        (CAST(certificate_key_type AS BINARY) = 'RSA' AND certificate_key_length = 4096)
        OR (CAST(certificate_key_type AS BINARY) = 'ECDSA' AND certificate_key_length IN (384, 512))
    );
