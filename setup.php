<?php
/**
 * أداة تهيئة قاعدة البيانات وتوليد كلمات المرور المشفرة بـ password_hash()
 * تعمل عبر المتصفح أو سطر الأوامر: php setup.php
 */

declare(strict_types=1);

require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/includes/functions.php';

$isCli = (PHP_SAPI === 'cli');
$message = null;
$error = null;

function run_database_setup(): array
{
    $dbName = str_replace('`', '', DB_NAME);
    try {
        $serverPdo = get_server_pdo();
        $serverPdo->exec("CREATE DATABASE IF NOT EXISTS `{$dbName}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
    } catch (Throwable $e) {
        // في الاستضافات المشتركة أو السحابية قد تكون القاعدة منشأة مسبقًا دون صلاحية CREATE DATABASE
    }

    $pdo = get_db();

    $schemaSql = file_get_contents(__DIR__ . '/database/schema.sql');
    if ($schemaSql === false) {
        throw new RuntimeException('تعذر قراءة ملف database/schema.sql');
    }
    // إزالة أوامر CREATE DATABASE و USE الثابتة للعمل على أي اسم قاعدة بيانات في الاستضافة السحابية
    $schemaSql = preg_replace('/CREATE\s+DATABASE\s+IF\s+NOT\s+EXISTS\b[\s\S]*?;/i', '', $schemaSql) ?? $schemaSql;
    $schemaSql = preg_replace('/USE\s+`[^`]+`\s*;/i', '', $schemaSql) ?? $schemaSql;

    // إسقاط الجداول بأمان لإعادة التهيئة النظيفة دون الحاجة لصلاحية DROP DATABASE
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
    foreach ([
        'request_comments', 'loan_repayments', 'project_legal_docs', 'customer_kyc',
        'password_resets', 'contact_messages', 'revenues', 'request_attachments',
        'notifications', 'activity_logs', 'financing_decisions', 'expenses',
        'financial_analyses', 'funding_requests', 'projects', 'users', 'financing_entities',
    ] as $tbl) {
        $pdo->exec("DROP TABLE IF EXISTS `{$tbl}`");
    }
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 1');

    $pdo->exec($schemaSql);

    $seedSql = file_get_contents(__DIR__ . '/database/seed.sql');
    if ($seedSql === false) {
        throw new RuntimeException('تعذر قراءة ملف database/seed.sql');
    }
    $pdo->exec($seedSql);

    // توليد كلمات مرور حقيقية عبر password_hash() لكل الحسابات التجريبية
    $demoPassword = (string)(getenv('DEMO_PASSWORD') ?: 'Tamweel@2026');
    $hash = password_hash($demoPassword, PASSWORD_DEFAULT);
    $upd = $pdo->prepare('UPDATE users SET password_hash = ?');
    $upd->execute([$hash]);

    // إنشاء ملفات PDF تجريبية صالحة للبيانات المبدئية في مسار التخزين الآمن
    $kybDir = UPLOAD_BASE_DIR . '/kyb';
    if (!is_dir($kybDir)) {
        mkdir($kybDir, 0755, true);
    }
    $samplePdf = "%PDF-1.4\n1 0 obj<< /Type /Catalog /Pages 2 0 R >>endobj\n2 0 obj<< /Type /Pages /Kids [3 0 R] /Count 1 >>endobj\n3 0 obj<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] >>endobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \ntrailer<< /Size 4 /Root 1 0 R >>\nstartxref\n190\n%%EOF\n";
    foreach ([
        'demo_cr_1.pdf', 'demo_tax_1.pdf', 'demo_tax_return_1.pdf', 'demo_income_1.pdf', 'demo_capital_1.pdf',
        'demo_cr_3.pdf', 'demo_tax_3.pdf', 'demo_tax_return_3.pdf', 'demo_income_3.pdf', 'demo_capital_3.pdf',
    ] as $demoFile) {
        if (!is_file($kybDir . '/' . $demoFile)) {
            file_put_contents($kybDir . '/' . $demoFile, $samplePdf);
        }
    }

    return [
        'password' => $demoPassword,
        'users'    => (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn(),
        'projects' => (int)$pdo->query('SELECT COUNT(*) FROM projects')->fetchColumn(),
        'requests' => (int)$pdo->query('SELECT COUNT(*) FROM funding_requests')->fetchColumn(),
    ];
}

if ($isCli) {
    try {
        $stats = run_database_setup();
        echo "Database initialized successfully!\n";
        echo "Demo Password: {$stats['password']}\n";
        echo "Users: {$stats['users']}, Projects: {$stats['projects']}, Requests: {$stats['requests']}\n";
    } catch (Throwable $e) {
        fwrite(STDERR, "Setup failed: " . $e->getMessage() . "\n");
        exit(1);
    }
    exit(0);
}

// حماية الإنتاج: منع تشغيل setup.php عبر الويب إلا في البيئة المحلية أو بواسطة مدير النظام المسجل
require_once __DIR__ . '/includes/auth.php';
$alreadyInitialized = false;
try {
    $chkPdo = get_db();
    $alreadyInitialized = ((int)$chkPdo->query('SELECT COUNT(*) FROM users')->fetchColumn()) > 0;
} catch (Throwable $e) {
    $alreadyInitialized = false;
}

$isLocalhost = in_array((string)($_SERVER['REMOTE_ADDR'] ?? ''), ['127.0.0.1', '::1'], true);
if ($alreadyInitialized) {
    $currentUser = current_user();
    if (!$currentUser || $currentUser['role'] !== 'admin') {
        http_response_code(403);
        include __DIR__ . '/includes/forbidden_view.php';
        exit;
    }
} elseif (APP_ENV !== 'local' && !$isLocalhost) {
    http_response_code(403);
    include __DIR__ . '/includes/forbidden_view.php';
    exit;
}

$csrf = get_csrf_token();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        $error = 'رمز الأمان غير صالح، يرجى تحديث الصفحة.';
    } else {
        try {
            $stats = run_database_setup();
            $message = sprintf(
                'تمت تهيئة قاعدة البيانات بنجاح! (%d مستخدمين، %d مشروعات، %d طلبات تمويل).',
                $stats['users'],
                $stats['projects'],
                $stats['requests']
            );
        } catch (Throwable $e) {
            $error = 'فشلت التهيئة؛ يرجى مراجعة إعدادات قاعدة البيانات.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>تهيئة النظام | <?= e(APP_SHORT_NAME) ?></title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
</head>
<body class="auth-body">
    <div class="auth-card" style="max-width:650px;width:100%;border-radius:18px;">
        <h1 style="color:var(--navy-900);margin-bottom:8px;">تهيئة قاعدة البيانات والبيانات التجريبية</h1>
        <p style="color:var(--text-secondary);margin-bottom:18px;">
            تقوم هذه الأداة بإنشاء الجداول السبعة عشر في قاعدة البيانات <code><?= e(DB_NAME) ?></code> وتوليد كلمات المرور المشفرة عبر <code>password_hash()</code>.
        </p>

        <?php if ($message): ?>
            <div class="alert alert-success"><?= e($message) ?></div>
            <a href="login.php" class="btn btn-primary">الانتقال إلى تسجيل الدخول</a>
        <?php endif; ?>

        <?php if ($error): ?>
            <div class="alert alert-danger"><?= e($error) ?></div>
        <?php endif; ?>

        <div class="alert alert-warning">
            تنبيه: تشغيل التهيئة يعيد ضبط البيانات إلى الحالة التجريبية الافتراضية. تأكد من تشغيل خادم MySQL وإعدادات الاتصال في <code>config/app.php</code>.
        </div>

        <form method="post">
            <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
            <button type="submit" class="btn btn-navy">إنشاء / إعادة تهيئة قاعدة البيانات الآن</button>
            <a href="login.php" class="btn btn-outline">العودة لتسجيل الدخول</a>
        </form>
    </div>
</body>
</html>
