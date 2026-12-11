-- ============================================================================
-- نظام تحليل تمويل المشروعات الصغيرة وريادة الأعمال
-- MySQL 8.0+ / MariaDB 10.4+ Database Schema
-- ============================================================================

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

CREATE DATABASE IF NOT EXISTS `tamweel_analytics`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `tamweel_analytics`;

-- ----------------------------------------------------------------------------
-- 1. جدول جهات التمويل (financing_entities)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `financing_entities` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `name` VARCHAR(180) NOT NULL,
    `entity_type` VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    `contact_person` VARCHAR(150) NOT NULL,
    `email` VARCHAR(180) NOT NULL,
    `phone` VARCHAR(40) NOT NULL,
    `address` VARCHAR(255) DEFAULT NULL,
    `financing_types` VARCHAR(255) NOT NULL COMMENT 'مثل: تمويل رأسمال عامل، تمويل أصول، قرض ميسر',
    `min_amount` DECIMAL(15,2) NOT NULL DEFAULT 5000.00,
    `max_amount` DECIMAL(15,2) NOT NULL DEFAULT 1000000.00,
    `annual_rate_percent` DECIMAL(5,2) NOT NULL DEFAULT 12.00 COMMENT 'معدل العائد السنوي الاسترشادي %',
    `max_term_months` INT UNSIGNED NOT NULL DEFAULT 60,
    `conditions` TEXT DEFAULT NULL,
    `status` ENUM('active', 'inactive') NOT NULL DEFAULT 'active',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_entities_status` (`status`),
    CONSTRAINT `chk_entity_amounts` CHECK (`max_amount` >= `min_amount`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 2. جدول المستخدمين والصلاحيات (users)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `full_name` VARCHAR(160) NOT NULL,
    `email` VARCHAR(180) NOT NULL,
    `phone` VARCHAR(40) NOT NULL,
    `password_hash` VARCHAR(255) NOT NULL,
    `role` ENUM('admin', 'project_owner', 'analyst', 'entity_rep') NOT NULL DEFAULT 'project_owner',
    `financing_entity_id` INT UNSIGNED DEFAULT NULL COMMENT 'يرتبط بممثل جهة التمويل فقط',
    `job_title` VARCHAR(120) DEFAULT NULL,
    `national_id` VARCHAR(30) DEFAULT NULL,
    `city` VARCHAR(100) DEFAULT NULL,
    `status` ENUM('active', 'inactive') NOT NULL DEFAULT 'active',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_users_email` (`email`),
    INDEX `idx_users_role` (`role`),
    INDEX `idx_users_status` (`status`),
    INDEX `idx_users_entity` (`financing_entity_id`),
    CONSTRAINT `fk_users_financing_entity`
        FOREIGN KEY (`financing_entity_id`) REFERENCES `financing_entities` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 3. جدول المشروعات الصغيرة (projects)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `projects` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL COMMENT 'صاحب المشروع',
    `name` VARCHAR(200) NOT NULL,
    `description` TEXT NOT NULL,
    `sector` VARCHAR(120) NOT NULL,
    `location` VARCHAR(160) NOT NULL,
    `established_date` DATE NOT NULL,
    `capital` DECIMAL(15,2) NOT NULL DEFAULT 0.00,
    `revenues` DECIMAL(15,2) NOT NULL DEFAULT 0.00 COMMENT 'الإيرادات الشهرية التقديرية',
    `costs` DECIMAL(15,2) NOT NULL DEFAULT 0.00 COMMENT 'التكاليف الشهرية الأساسية',
    `net_profit` DECIMAL(15,2) NOT NULL DEFAULT 0.00 COMMENT 'صافي الربح الشهري الأساسي',
    `employees_count` INT UNSIGNED NOT NULL DEFAULT 1,
    `status` ENUM('active', 'under_study', 'funded', 'archived') NOT NULL DEFAULT 'active',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_projects_user` (`user_id`),
    INDEX `idx_projects_sector` (`sector`),
    INDEX `idx_projects_status` (`status`),
    CONSTRAINT `fk_projects_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. جدول طلبات التمويل (funding_requests)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `funding_requests` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `request_code` VARCHAR(32) NOT NULL,
    `project_id` INT UNSIGNED NOT NULL,
    `user_id` INT UNSIGNED NOT NULL COMMENT 'مقدم الطلب (صاحب المشروع)',
    `financing_entity_id` INT UNSIGNED NOT NULL,
    `assigned_analyst_id` INT UNSIGNED DEFAULT NULL COMMENT 'محلل التمويل المسند إليه الطلب',
    `requested_amount` DECIMAL(15,2) NOT NULL,
    `repayment_months` INT UNSIGNED NOT NULL,
    `purpose` TEXT NOT NULL,
    `request_date` DATE NOT NULL,
    `status` ENUM('pending', 'under_study', 'analyzed', 'approved', 'conditional', 'rejected', 'cancelled') NOT NULL DEFAULT 'pending',
    `notes` TEXT DEFAULT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_funding_request_code` (`request_code`),
    INDEX `idx_fr_project` (`project_id`),
    INDEX `idx_fr_user` (`user_id`),
    INDEX `idx_fr_entity` (`financing_entity_id`),
    INDEX `idx_fr_analyst` (`assigned_analyst_id`),
    INDEX `idx_fr_status` (`status`),
    INDEX `idx_fr_date` (`request_date`),
    CONSTRAINT `fk_fr_project`
        FOREIGN KEY (`project_id`) REFERENCES `projects` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT `fk_fr_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT `fk_fr_entity`
        FOREIGN KEY (`financing_entity_id`) REFERENCES `financing_entities` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT `fk_fr_analyst`
        FOREIGN KEY (`assigned_analyst_id`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 5. جدول التحليل المالي (financial_analyses)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `financial_analyses` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `funding_request_id` INT UNSIGNED NOT NULL,
    `analyst_id` INT UNSIGNED NOT NULL,
    `total_revenues` DECIMAL(15,2) NOT NULL DEFAULT 0.00,
    `total_expenses` DECIMAL(15,2) NOT NULL DEFAULT 0.00,
    `net_profit` DECIMAL(15,2) NOT NULL DEFAULT 0.00,
    `profit_margin` DECIMAL(7,2) NOT NULL DEFAULT 0.00,
    `existing_obligations` DECIMAL(15,2) NOT NULL DEFAULT 0.00 COMMENT 'التزامات شهرية قائمة على المشروع',
    `debt_to_income_ratio` DECIMAL(7,2) NOT NULL DEFAULT 0.00 COMMENT 'نسبة الالتزامات %',
    `repayment_capacity_score` TINYINT UNSIGNED NOT NULL DEFAULT 50 COMMENT 'تقييم القدرة على السداد من 100',
    `repayment_capacity_level` ENUM('high', 'medium', 'low') NOT NULL DEFAULT 'medium',
    `risk_level` ENUM('low', 'medium', 'high') NOT NULL DEFAULT 'medium',
    `expected_monthly_installment` DECIMAL(15,2) NOT NULL DEFAULT 0.00,
    `assumed_annual_rate` DECIMAL(5,2) NOT NULL DEFAULT 12.00 COMMENT 'الافتراض المستخدم لحساب القسط التقديري %',
    `recommendation` ENUM('strongly_recommend', 'recommend_with_conditions', 'defer', 'reject') NOT NULL DEFAULT 'recommend_with_conditions',
    `analyst_notes` TEXT NOT NULL,
    `visible_to_owner` TINYINT(1) NOT NULL DEFAULT 1 COMMENT 'هل يظهر ملخص التحليل لصاحب المشروع',
    `analysis_date` DATE NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_analysis_request` (`funding_request_id`),
    INDEX `idx_fa_analyst` (`analyst_id`),
    INDEX `idx_fa_risk` (`risk_level`),
    CONSTRAINT `fk_fa_request`
        FOREIGN KEY (`funding_request_id`) REFERENCES `funding_requests` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_fa_analyst`
        FOREIGN KEY (`analyst_id`) REFERENCES `users` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 6. جدول المصروفات (expenses)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `expenses` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `project_id` INT UNSIGNED NOT NULL,
    `recorded_by` INT UNSIGNED NOT NULL,
    `expense_type` VARCHAR(120) NOT NULL,
    `amount` DECIMAL(15,2) NOT NULL,
    `expense_date` DATE NOT NULL,
    `description` TEXT DEFAULT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_expenses_project` (`project_id`),
    INDEX `idx_expenses_date` (`expense_date`),
    INDEX `idx_expenses_type` (`expense_type`),
    CONSTRAINT `fk_expenses_project`
        FOREIGN KEY (`project_id`) REFERENCES `projects` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_expenses_user`
        FOREIGN KEY (`recorded_by`) REFERENCES `users` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 7. جدول قرارات التمويل (financing_decisions)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `financing_decisions` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `funding_request_id` INT UNSIGNED NOT NULL,
    `entity_rep_id` INT UNSIGNED NOT NULL,
    `financing_entity_id` INT UNSIGNED NOT NULL,
    `decision` ENUM('approved', 'conditional', 'rejected') NOT NULL,
    `approved_amount` DECIMAL(15,2) NOT NULL DEFAULT 0.00,
    `approved_months` INT UNSIGNED NOT NULL DEFAULT 0,
    `annual_rate_percent` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    `decision_date` DATE NOT NULL,
    `decision_notes` TEXT NOT NULL,
    `conditions_text` TEXT DEFAULT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_decision_request` (`funding_request_id`),
    INDEX `idx_fd_entity` (`financing_entity_id`),
    INDEX `idx_fd_decision` (`decision`),
    CONSTRAINT `fk_fd_request`
        FOREIGN KEY (`funding_request_id`) REFERENCES `funding_requests` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT `fk_fd_rep`
        FOREIGN KEY (`entity_rep_id`) REFERENCES `users` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT `fk_fd_entity`
        FOREIGN KEY (`financing_entity_id`) REFERENCES `financing_entities` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 8. جدول سجل النشاطات والتدقيق (activity_logs)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `activity_logs` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED DEFAULT NULL,
    `action` VARCHAR(100) NOT NULL,
    `entity_type` VARCHAR(80) NOT NULL,
    `entity_id` INT UNSIGNED DEFAULT NULL,
    `details` TEXT DEFAULT NULL,
    `ip_address` VARCHAR(45) DEFAULT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_logs_user` (`user_id`),
    INDEX `idx_logs_entity` (`entity_type`, `entity_id`),
    INDEX `idx_logs_created` (`created_at`),
    CONSTRAINT `fk_logs_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 9. جدول الإشعارات الداخلية (notifications)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `notifications` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    `title` VARCHAR(180) NOT NULL,
    `message` TEXT NOT NULL,
    `link` VARCHAR(255) DEFAULT NULL,
    `is_read` TINYINT(1) NOT NULL DEFAULT 0,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_notif_user_read` (`user_id`, `is_read`),
    CONSTRAINT `fk_notif_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 10. جدول مرفقات ومستندات طلبات التمويل (request_attachments)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `request_attachments` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `funding_request_id` INT UNSIGNED NOT NULL,
    `uploaded_by` INT UNSIGNED NOT NULL,
    `title` VARCHAR(180) NOT NULL,
    `original_name` VARCHAR(255) NOT NULL,
    `stored_name` VARCHAR(255) NOT NULL,
    `mime_type` VARCHAR(120) NOT NULL,
    `file_size` INT UNSIGNED NOT NULL DEFAULT 0,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_att_request` (`funding_request_id`),
    CONSTRAINT `fk_att_request`
        FOREIGN KEY (`funding_request_id`) REFERENCES `funding_requests` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_att_user`
        FOREIGN KEY (`uploaded_by`) REFERENCES `users` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 11. جدول الإيرادات التفصيلية للمشروعات (revenues)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `revenues` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `project_id` INT UNSIGNED NOT NULL,
    `recorded_by` INT UNSIGNED NOT NULL,
    `revenue_source` VARCHAR(140) NOT NULL,
    `amount` DECIMAL(15,2) NOT NULL,
    `revenue_date` DATE NOT NULL,
    `description` TEXT DEFAULT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_revenues_project` (`project_id`),
    INDEX `idx_revenues_date` (`revenue_date`),
    CONSTRAINT `fk_revenues_project`
        FOREIGN KEY (`project_id`) REFERENCES `projects` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_revenues_user`
        FOREIGN KEY (`recorded_by`) REFERENCES `users` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 12. جدول رسائل التواصل (contact_messages)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `contact_messages` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `name` VARCHAR(150) NOT NULL,
    `email` VARCHAR(180) NOT NULL,
    `phone` VARCHAR(40) DEFAULT NULL,
    `subject` VARCHAR(180) NOT NULL,
    `message` TEXT NOT NULL,
    `is_read` TINYINT(1) NOT NULL DEFAULT 0,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_contact_read` (`is_read`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 13. جدول رموز استعادة كلمة المرور (password_resets)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `password_resets` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    `token_hash` VARCHAR(64) NOT NULL,
    `expires_at` DATETIME NOT NULL,
    `used_at` DATETIME DEFAULT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_reset_token_hash` (`token_hash`),
    INDEX `idx_reset_user` (`user_id`),
    CONSTRAINT `fk_reset_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 14. جدول التحقق من العميل والبيانات البنكية والموافقة القانونية (customer_kyc)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `customer_kyc` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    `national_id_expiry` DATE DEFAULT NULL,
    `full_address` VARCHAR(255) NOT NULL,
    `bank_name` VARCHAR(140) NOT NULL,
    `bank_account_holder` VARCHAR(160) NOT NULL,
    `iban` VARCHAR(64) NOT NULL,
    `account_number` VARCHAR(64) DEFAULT NULL,
    `id_front_file` VARCHAR(255) DEFAULT NULL,
    `id_back_file` VARCHAR(255) DEFAULT NULL,
    `legal_consent` TINYINT(1) NOT NULL DEFAULT 0,
    `consent_at` DATETIME DEFAULT NULL,
    `consent_ip` VARCHAR(45) DEFAULT NULL,
    `verification_status` ENUM('pending', 'verified', 'incomplete', 'rejected') NOT NULL DEFAULT 'pending',
    `reviewer_notes` TEXT DEFAULT NULL,
    `reviewed_by` INT UNSIGNED DEFAULT NULL,
    `reviewed_at` DATETIME DEFAULT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_kyc_user` (`user_id`),
    INDEX `idx_kyc_status` (`verification_status`),
    CONSTRAINT `fk_kyc_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_kyc_reviewer`
        FOREIGN KEY (`reviewed_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 15. جدول المستندات والبيانات القانونية للمشروعات (project_legal_docs)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `project_legal_docs` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `project_id` INT UNSIGNED NOT NULL,
    `legal_form` VARCHAR(120) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    `commercial_register_no` VARCHAR(80) NOT NULL,
    `commercial_register_expiry` DATE DEFAULT NULL,
    `tax_card_no` VARCHAR(80) NOT NULL,
    `license_no` VARCHAR(80) DEFAULT NULL,
    `premise_type` ENUM('owned', 'leased') NOT NULL DEFAULT 'leased',
    `guarantee_type` VARCHAR(140) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    `guarantee_details` VARCHAR(255) DEFAULT NULL,
    `cr_document_file` VARCHAR(255) DEFAULT NULL,
    `tax_document_file` VARCHAR(255) DEFAULT NULL,
    `tax_return_file` VARCHAR(255) DEFAULT NULL,
    `monthly_income_proof_file` VARCHAR(255) DEFAULT NULL COMMENT 'كشف حساب بنكي أو قوائم تثبت الدخل الشهري',
    `capital_proof_file` VARCHAR(255) DEFAULT NULL COMMENT 'شهادة إيداع أو إثبات رأس المال والأصول',
    `license_document_file` VARCHAR(255) DEFAULT NULL,
    `guarantee_document_file` VARCHAR(255) DEFAULT NULL COMMENT 'مستند ضمان السداد',
    `verification_status` ENUM('pending', 'verified', 'incomplete', 'rejected') NOT NULL DEFAULT 'pending',
    `reviewer_notes` TEXT DEFAULT NULL,
    `reviewed_by` INT UNSIGNED DEFAULT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_legal_project` (`project_id`),
    INDEX `idx_legal_status` (`verification_status`),
    CONSTRAINT `fk_legal_project`
        FOREIGN KEY (`project_id`) REFERENCES `projects` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_legal_reviewer`
        FOREIGN KEY (`reviewed_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 16. جدول متابعة سداد الأقساط الفعلية والتحصيل (loan_repayments)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `loan_repayments` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `funding_request_id` INT UNSIGNED NOT NULL,
    `installment_number` INT UNSIGNED NOT NULL,
    `due_date` DATE NOT NULL,
    `due_amount` DECIMAL(15,2) NOT NULL,
    `paid_amount` DECIMAL(15,2) NOT NULL DEFAULT 0.00,
    `paid_date` DATE DEFAULT NULL,
    `payment_method` VARCHAR(80) DEFAULT NULL,
    `reference_no` VARCHAR(80) DEFAULT NULL,
    `status` ENUM('pending', 'paid', 'partial', 'overdue') NOT NULL DEFAULT 'pending',
    `notes` TEXT DEFAULT NULL,
    `recorded_by` INT UNSIGNED DEFAULT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_repayment_req_inst` (`funding_request_id`, `installment_number`),
    INDEX `idx_rep_due` (`due_date`),
    INDEX `idx_rep_status` (`status`),
    CONSTRAINT `fk_rep_request`
        FOREIGN KEY (`funding_request_id`) REFERENCES `funding_requests` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT `fk_rep_user`
        FOREIGN KEY (`recorded_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 17. جدول المراسلات والتعليقات داخل طلب التمويل (request_comments)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `request_comments` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `funding_request_id` INT UNSIGNED NOT NULL,
    `user_id` INT UNSIGNED NOT NULL,
    `message` TEXT NOT NULL,
    `is_internal` TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 = ملاحظة داخلية بين المحلل وجهة التمويل فقط',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_rc_request` (`funding_request_id`),
    CONSTRAINT `fk_rc_request`
        FOREIGN KEY (`funding_request_id`) REFERENCES `funding_requests` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_rc_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SET FOREIGN_KEY_CHECKS = 1;
