-- 旧默认阈值切换到新默认区间。自定义阈值及其 75% 分别转换为上限和下限。
ALTER TABLE job_settings
    ADD COLUMN renewal_threshold_min DECIMAL(3, 2) NOT NULL DEFAULT 0.30,
    ADD COLUMN renewal_threshold_max DECIMAL(3, 2) NOT NULL DEFAULT 0.50;

UPDATE job_settings
SET renewal_threshold_min = GREATEST(
        0.01,
        LEAST(ROUND(renewal_threshold * 0.75, 2), ROUND(renewal_threshold, 2) - 0.01)
    ),
    renewal_threshold_max = LEAST(0.99, GREATEST(0.02, ROUND(renewal_threshold, 2)))
WHERE id = 1 AND renewal_threshold <> 0.333333333333333333;

ALTER TABLE job_settings
    DROP CHECK chk_job_settings_renewal_threshold,
    DROP COLUMN renewal_threshold,
    DROP CHECK job_settings_chk_6,
    DROP COLUMN deployment_wait_seconds,
    ADD CONSTRAINT chk_job_settings_renewal_threshold_range CHECK (
        0 < renewal_threshold_min
        AND renewal_threshold_min < renewal_threshold_max
        AND renewal_threshold_max < 1
    );
