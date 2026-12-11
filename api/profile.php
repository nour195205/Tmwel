<?php
/**
 * API الملف الشخصي وتغيير كلمة المرور للمستخدم المسجل
 */

declare(strict_types=1);

require_once __DIR__ . '/../includes/auth.php';

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
require_api_csrf();

$user = require_api_auth();
$pdo = get_db();

if ($method === 'GET') {
    $stmt = $pdo->prepare(
        'SELECT u.id, u.full_name, u.email, u.phone, u.role, u.job_title, u.national_id, u.city, u.created_at,
                fe.name AS financing_entity_name
         FROM users u
         LEFT JOIN financing_entities fe ON fe.id = u.financing_entity_id
         WHERE u.id = ? LIMIT 1'
    );
    $stmt->execute([(int)$user['id']]);
    json_response(['success' => true, 'profile' => $stmt->fetch()]);
}

if ($method === 'PUT') {
    $input = get_json_input();
    $action = clean_string($input['action'] ?? 'update_profile', 40);

    if ($action === 'change_password') {
        $current = (string)($input['current_password'] ?? '');
        $newPass = (string)($input['new_password'] ?? '');
        $confirm = (string)($input['confirm_password'] ?? '');

        $passErr = validate_strong_password($newPass);
        if ($current === '' || $passErr !== null) {
            json_response(['success' => false, 'message' => $current === '' ? 'يرجى إدخال كلمة المرور الحالية.' : $passErr], 422);
        }
        if ($newPass !== $confirm) {
            json_response(['success' => false, 'message' => 'كلمتا المرور الجديدتان غير متطابقتين.'], 422);
        }

        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = ? LIMIT 1');
        $stmt->execute([(int)$user['id']]);
        $hash = (string)$stmt->fetchColumn();

        if (!password_verify($current, $hash)) {
            json_response(['success' => false, 'message' => 'كلمة المرور الحالية غير صحيحة.'], 422);
        }

        $newHash = password_hash($newPass, PASSWORD_DEFAULT);
        $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?')->execute([$newHash, (int)$user['id']]);
        session_regenerate_id(true);
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        log_activity($pdo, (int)$user['id'], 'تغيير_كلمة_المرور', 'users', (int)$user['id'], 'قام المستخدم بتحديث كلمة مروره');
        json_response(['success' => true, 'message' => 'تم تغيير كلمة المرور بنجاح.', 'csrf_token' => $_SESSION['csrf_token']]);
    }

    $fullName = clean_string($input['full_name'] ?? '', 160);
    $phone = clean_string($input['phone'] ?? '', 40);
    $city = clean_string($input['city'] ?? '', 100);
    $jobTitle = clean_string($input['job_title'] ?? '', 120);
    $nationalId = clean_string($input['national_id'] ?? '', 30);

    if ($fullName === '' || $phone === '') {
        json_response(['success' => false, 'message' => 'الاسم الكامل ورقم الهاتف مطلوبان.'], 422);
    }

    $upd = $pdo->prepare('UPDATE users SET full_name=?, phone=?, city=?, job_title=?, national_id=? WHERE id=?');
    $upd->execute([$fullName, $phone, $city ?: null, $jobTitle ?: null, $nationalId ?: null, (int)$user['id']]);
    $_SESSION['user_name'] = $fullName;
    log_activity($pdo, (int)$user['id'], 'تحديث_الملف_الشخصي', 'users', (int)$user['id'], 'تحديث بيانات الملف الشخصي');
    json_response(['success' => true, 'message' => 'تم تحديث بيانات الملف الشخصي بنجاح.']);
}

json_response(['success' => false, 'message' => 'طريقة الطلب غير مدعومة.'], 405);
