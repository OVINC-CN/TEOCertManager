-- 以小数保存剩余有效期比例，默认保留三分之一的续签边界。
ALTER TABLE job_settings
    ADD COLUMN renewal_threshold DECIMAL(19, 18) NOT NULL DEFAULT 0.333333333333333333,
    ADD CONSTRAINT chk_job_settings_renewal_threshold CHECK (
        renewal_threshold > 0 AND renewal_threshold < 1
    );
