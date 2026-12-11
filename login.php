<?php
/**
 * صفحة تسجيل الدخول الآمنة
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';

if (current_user()) {
    header('Location: dashboard.php');
    exit;
}

$error = null;
$dbMissing = false;
$csrf = get_csrf_token();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        $error = 'انتهت صلاحية الجلسة، يرجى إعادة تحميل الصفحة والمحاولة مرة أخرى.';
    } else {
        $email = mb_strtolower(clean_string($_POST['email'] ?? '', 180), 'UTF-8');
        $password = (string)($_POST['password'] ?? '');

        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || $password === '') {
            $error = 'يرجى إدخال البريد الإلكتروني وكلمة المرور.';
        } else {
            $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
            if (!check_rate_limit('login_ip', $ip, 20, 900) || !check_rate_limit('login_email', $email, 10, 900)) {
                http_response_code(429);
                $error = 'تم تجاوز عدد محاولات تسجيل الدخول المسموح بها. يرجى المحاولة بعد 15 دقيقة.';
            } else {
                try {
                    $pdo = get_db();
                    $stmt = $pdo->prepare('SELECT * FROM users WHERE email = ? LIMIT 1');
                    $stmt->execute([$email]);
                    $user = $stmt->fetch();

                    // التحقق الثابت زمنيًا لتقليل تسريب وجود الحسابات عبر فروق التوقيت
                    $dummyHash = '$2y$10$usesomesillystringfore7hnbRJHxXVLeakoG8K30oukPsA.ztMG';
                    $validPass = password_verify($password, $user ? (string)$user['password_hash'] : $dummyHash);

                    if (!$user || !$validPass) {
                        $error = 'بيانات الدخول غير صحيحة.';
                    } elseif ($user['status'] !== 'active') {
                        $error = 'هذا الحساب معطل حاليًا، يرجى التواصل مع مدير النظام.';
                    } else {
                        login_user($user);
                        log_activity($pdo, (int)$user['id'], 'تسجيل_دخول', 'users', (int)$user['id'], 'تسجيل دخول ناجح إلى النظام');
                        header('Location: dashboard.php');
                        exit;
                    }
                } catch (PDOException $e) {
                    $dbMissing = true;
                    $error = 'تعذر الاتصال بقاعدة البيانات أو الجداول غير مهيأة بعد.';
                }
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>تسجيل الدخول | <?= e(APP_SHORT_NAME) ?></title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
</head>
<body class="auth-body">
    <div class="auth-wrapper">
        <aside class="auth-aside">
            <div>
                <div class="brand-logo" style="margin-bottom:20px;">
                    <span class="brand-mark">ت</span>
                    <div>
                        <strong>تمويلك</strong>
                        <small>نظام تحليل تمويل المشروعات الصغيرة</small>
                    </div>
                </div>
                <h2 style="font-size:24px;margin-bottom:10px;">مرحبًا بعودتك إلى منصة التمويل والتحليل المالي</h2>
                <p style="color:#cbd5e1;font-size:14px;">
                    منصة متكاملة تربط رواد الأعمال بالمحللين الماليين وجهات التمويل وفق صلاحيات دقيقة وتقارير واضحة.
                </p>
            </div>

            <?php if (APP_DEMO_MODE): ?>
            <div class="demo-box">
                <strong style="display:block;margin-bottom:6px;">حسابات تجريبية للاختبار (وضع العرض التجريبي فقط)</strong>
                <button type="button" class="demo-btn" onclick="fillDemo('admin@tamweel.local')">
                    <span>مدير النظام (Admin)</span><span>admin@tamweel.local</span>
                </button>
                <button type="button" class="demo-btn" onclick="fillDemo('owner1@tamweel.local')">
                    <span>صاحب مشروع (Project Owner)</span><span>owner1@tamweel.local</span>
                </button>
                <button type="button" class="demo-btn" onclick="fillDemo('analyst@tamweel.local')">
                    <span>محلل التمويل (Funding Analyst)</span><span>analyst@tamweel.local</span>
                </button>
                <button type="button" class="demo-btn" onclick="fillDemo('entity1@tamweel.local')">
                    <span>ممثل جهة التمويل (Entity Rep)</span><span>entity1@tamweel.local</span>
                </button>
            </div>
            <?php endif; ?>
        </aside>

        <section class="auth-card">
            <h1 style="color:var(--navy-900);font-size:24px;margin-bottom:6px;">تسجيل الدخول</h1>
            <p style="color:var(--text-muted);font-size:14px;margin-bottom:22px;">أدخل بيانات حسابك للوصول إلى لوحة التحكم</p>

            <?php if ($error): ?>
                <div class="alert alert-danger">
                    <?= e($error) ?>
                    <?php if ($dbMissing): ?>
                        <div style="margin-top:8px;">
                            <a href="setup.php" class="btn btn-sm btn-navy">تشغيل أداة تهيئة قاعدة البيانات</a>
                        </div>
                    <?php endif; ?>
                </div>
            <?php endif; ?>

            <form method="post" style="display:flex;flex-direction:column;gap:14px;">
                <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
                <div class="form-group">
                    <label class="form-label" for="email">البريد الإلكتروني</label>
                    <input class="form-control" type="email" id="email" name="email" required value="<?= e($_POST['email'] ?? '') ?>" placeholder="example@tamweel.local">
                </div>
                <div class="form-group">
                    <label class="form-label" for="password">كلمة المرور</label>
                    <input class="form-control" type="password" id="password" name="password" required placeholder="••••••••">
                </div>
                <button type="submit" class="btn btn-primary" style="width:100%;padding:12px;">دخول إلى النظام</button>
            </form>

            <div style="margin-top:20px;display:flex;justify-content:space-between;font-size:13.5px;color:var(--text-secondary);flex-wrap:wrap;gap:8px;">
                <span>ليس لديك حساب؟ <a href="register.php" style="color:var(--blue-600);font-weight:700;">إنشاء حساب صاحب مشروع</a></span>
                <a href="forgot_password.php" style="color:var(--blue-600);font-weight:700;">نسيت كلمة المرور؟</a>
                <a href="index.php" style="color:var(--text-muted);">الصفحة الرئيسية</a>
            </div>
        </section>
    </div>

    <?php if (APP_DEMO_MODE): ?>
    <script>
        function fillDemo(email) {
            document.getElementById('email').value = email;
            document.getElementById('password').focus();
        }
    </script>
    <?php endif; ?>
</body>
</html>
