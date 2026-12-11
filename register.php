<?php
/**
 * صفحة إنشاء حساب صاحب مشروع جديد
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';

if (current_user()) {
    header('Location: dashboard.php');
    exit;
}

$error = null;
$csrf = get_csrf_token();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        $error = 'رمز الأمان غير صالح، يرجى تحديث الصفحة.';
    } else {
        $fullName = clean_string($_POST['full_name'] ?? '', 160);
        $email = mb_strtolower(clean_string($_POST['email'] ?? '', 180), 'UTF-8');
        $phone = clean_string($_POST['phone'] ?? '', 40);
        $city = clean_string($_POST['city'] ?? '', 100);
        $nationalId = clean_string($_POST['national_id'] ?? '', 30);
        $password = (string)($_POST['password'] ?? '');
        $confirm = (string)($_POST['confirm_password'] ?? '');

        $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
        $passError = validate_strong_password($password);

        if (!check_rate_limit('register_ip', $ip, 5, 900)) {
            http_response_code(429);
            $error = 'تم تجاوز الحد المسموح لإنشاء الحسابات مؤقتًا. يرجى المحاولة لاحقًا.';
        } elseif ($fullName === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || $phone === '') {
            $error = 'يرجى إدخال الاسم الكامل والبريد الإلكتروني الصحيح ورقم الهاتف.';
        } elseif ($passError !== null) {
            $error = $passError;
        } elseif ($password !== $confirm) {
            $error = 'كلمتا المرور غير متطابقتين.';
        } else {
            try {
                $pdo = get_db();
                $dup = $pdo->prepare('SELECT id FROM users WHERE email = ? LIMIT 1');
                $dup->execute([$email]);
                if ($dup->fetchColumn()) {
                    $error = 'هذا البريد الإلكتروني مسجل مسبقًا.';
                } else {
                    $hash = password_hash($password, PASSWORD_DEFAULT);
                    $stmt = $pdo->prepare(
                        "INSERT INTO users (full_name, email, phone, password_hash, role, city, national_id, status)
                         VALUES (?, ?, ?, ?, 'project_owner', ?, ?, 'active')"
                    );
                    $stmt->execute([$fullName, $email, $phone, $hash, $city ?: null, $nationalId ?: null]);
                    $userId = (int)$pdo->lastInsertId();

                    $uStmt = $pdo->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
                    $uStmt->execute([$userId]);
                    $newUser = $uStmt->fetch();
                    login_user($newUser);
                    log_activity($pdo, $userId, 'تسجيل_حساب_جديد', 'users', $userId, 'تسجيل صاحب مشروع جديد');
                    header('Location: dashboard.php');
                    exit;
                }
            } catch (PDOException $e) {
                $error = 'تعذر إنشاء الحساب؛ تأكد من تهيئة قاعدة البيانات عبر setup.php.';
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
    <title>إنشاء حساب | <?= e(APP_SHORT_NAME) ?></title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
</head>
<body class="auth-body">
    <div class="auth-card" style="max-width:620px;width:100%;border-radius:18px;">
        <h1 style="color:var(--navy-900);font-size:24px;margin-bottom:6px;">إنشاء حساب صاحب مشروع</h1>
        <p style="color:var(--text-muted);font-size:14px;margin-bottom:20px;">
            سجّل بياناتك لإضافة مشروعاتك الصغيرة وتقديم طلبات التمويل ومتابعة نتائج التحليل.
        </p>

        <?php if ($error): ?>
            <div class="alert alert-danger"><?= e($error) ?></div>
        <?php endif; ?>

        <form method="post" class="form-grid">
            <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
            <div class="form-group full">
                <label class="form-label">الاسم الكامل *</label>
                <input class="form-control" type="text" name="full_name" required value="<?= e($_POST['full_name'] ?? '') ?>">
            </div>
            <div class="form-group">
                <label class="form-label">البريد الإلكتروني *</label>
                <input class="form-control" type="email" name="email" required value="<?= e($_POST['email'] ?? '') ?>">
            </div>
            <div class="form-group">
                <label class="form-label">رقم الهاتف *</label>
                <input class="form-control" type="text" name="phone" required value="<?= e($_POST['phone'] ?? '') ?>">
            </div>
            <div class="form-group">
                <label class="form-label">المدينة / المحافظة</label>
                <input class="form-control" type="text" name="city" value="<?= e($_POST['city'] ?? '') ?>">
            </div>
            <div class="form-group">
                <label class="form-label">الرقم القومي / الهوية</label>
                <input class="form-control" type="text" name="national_id" value="<?= e($_POST['national_id'] ?? '') ?>">
            </div>
            <div class="form-group">
                <label class="form-label">كلمة المرور (8 أحرف فأكثر بأحرف وأرقام) *</label>
                <input class="form-control" type="password" name="password" required minlength="8">
            </div>
            <div class="form-group">
                <label class="form-label">تأكيد كلمة المرور *</label>
                <input class="form-control" type="password" name="confirm_password" required minlength="8">
            </div>
            <div class="form-group full">
                <button type="submit" class="btn btn-primary" style="width:100%;padding:12px;">إنشاء الحساب والدخول للنظام</button>
            </div>
        </form>

        <div style="margin-top:18px;text-align:center;font-size:13.5px;">
            لديك حساب بالفعل؟ <a href="login.php" style="color:var(--blue-600);font-weight:700;">تسجيل الدخول</a>
        </div>
    </div>
</body>
</html>
