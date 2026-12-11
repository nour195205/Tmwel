<?php
/**
 * نموذج إعدادات بيئة الإنتاج (انسخ هذا الملف إلى config/env.php وعدّل القيم)
 * تنبيه أمني: ملف config/env.php مستثنى من Git ولا يجب رفعه أبدًا إلى مستودع عام.
 */

declare(strict_types=1);

define('APP_ENV', 'production');
define('APP_DEMO_MODE', false);

define('DB_HOST', 'sqlXXX.infinityfree.com');
define('DB_PORT', '3306');
define('DB_NAME', 'if0_XXXXXXXX_tamweel_analytics');
define('DB_USER', 'if0_XXXXXXXX');
define('DB_PASS', 'YOUR_MYSQL_PASSWORD_HERE');
define('DB_CHARSET', 'utf8mb4');
