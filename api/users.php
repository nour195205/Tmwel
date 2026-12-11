<?php
/**
 * API إدارة المستخدمين وأصحاب المشروعات والصلاحيات
 */

declare(strict_types=1);

require_once __DIR__ . '/../includes/auth.php';

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
require_api_csrf();

$pdo = get_db();

if ($method === 'GET') {
    $mode = $_GET['mode'] ?? 'all';
    if ($mode === 'owners') {
        $user = require_api_auth(['admin', 'analyst']);
        $ownerWhere = "u.role = 'project_owner'";
        $ownerParams = [];
        if ($user['role'] === 'analyst') {
            $ownerWhere .= ' AND u.id IN (SELECT fr2.user_id FROM funding_requests fr2 WHERE fr2.assigned_analyst_id = ? OR fr2.assigned_analyst_id IS NULL)';
            $ownerParams[] = (int)$user['id'];
        }
        $stmt = $pdo->prepare(
            "SELECT u.id, u.full_name, u.email, u.phone, u.city, u.national_id, u.job_title, u.status, u.created_at,
                    COUNT(DISTINCT p.id) AS projects_count,
                    COALESCE(SUM(p.capital), 0) AS total_capital,
                    COUNT(DISTINCT fr.id) AS requests_count
             FROM users u
             LEFT JOIN projects p ON p.user_id = u.id
             LEFT JOIN funding_requests fr ON fr.user_id = u.id
             WHERE $ownerWhere
             GROUP BY u.id
             ORDER BY u.id DESC"
        );
        $stmt->execute($ownerParams);
        $owners = $stmt->fetchAll();
        if ($user['role'] !== 'admin') {
            foreach ($owners as &$o) {
                $o['national_id'] = mask_sensitive_value($o['national_id']);
            }
            unset($o);
        }
        json_response([
            'success' => true,
            'owners'  => $owners,
        ]);
    }

    $user = require_api_auth(['admin']);
    $usersStmt = $pdo->query(
        "SELECT u.id, u.full_name, u.email, u.phone, u.role, u.financing_entity_id,
                u.job_title, u.national_id, u.city, u.status, u.created_at,
                fe.name AS financing_entity_name,
                (SELECT COUNT(*) FROM projects p WHERE p.user_id = u.id) AS projects_count
         FROM users u
         LEFT JOIN financing_entities fe ON fe.id = u.financing_entity_id
         ORDER BY u.id DESC"
    );
    $entitiesStmt = $pdo->query("SELECT id, name FROM financing_entities ORDER BY name ASC");

    json_response([
        'success'  => true,
        'users'    => $usersStmt->fetchAll(),
        'entities' => $entitiesStmt->fetchAll(),
    ]);
}

// عمليات الكتابة مقتصرة على مدير النظام فقط
$admin = require_api_auth(['admin']);
$input = get_json_input();

if ($method === 'POST') {
    $fullName = clean_string($input['full_name'] ?? '', 160);
    $email = mb_strtolower(clean_string($input['email'] ?? '', 180), 'UTF-8');
    $phone = clean_string($input['phone'] ?? '', 40);
    $password = (string)($input['password'] ?? '');
    $role = clean_string($input['role'] ?? 'project_owner', 30);
    $entityId = !empty($input['financing_entity_id']) ? (int)$input['financing_entity_id'] : null;
    $jobTitle = clean_string($input['job_title'] ?? '', 120);
    $nationalId = clean_string($input['national_id'] ?? '', 30);
    $city = clean_string($input['city'] ?? '', 100);
    $status = ($input['status'] ?? 'active') === 'inactive' ? 'inactive' : 'active';

    $allowedRoles = array_keys(get_role_labels());
    if ($fullName === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || $phone === '') {
        json_response(['success' => false, 'message' => 'يرجى إدخال الاسم والبريد الإلكتروني الصحيح ورقم الهاتف.'], 422);
    }
    if (!in_array($role, $allowedRoles, true)) {
        json_response(['success' => false, 'message' => 'الدور الوظيفي المحدد غير صالح.'], 422);
    }
    $passErr = validate_strong_password($password);
    if ($passErr !== null) {
        json_response(['success' => false, 'message' => $passErr], 422);
    }
    if ($role === 'entity_rep' && !$entityId) {
        json_response(['success' => false, 'message' => 'يجب تحديد جهة التمويل لممثل جهة التمويل.'], 422);
    }
    if ($role !== 'entity_rep') {
        $entityId = null;
    }

    $dup = $pdo->prepare('SELECT id FROM users WHERE email = ? LIMIT 1');
    $dup->execute([$email]);
    if ($dup->fetchColumn()) {
        json_response(['success' => false, 'message' => 'البريد الإلكتروني مستخدم بالفعل.'], 409);
    }

    $hash = password_hash($password, PASSWORD_DEFAULT);
    $stmt = $pdo->prepare(
        'INSERT INTO users (full_name, email, phone, password_hash, role, financing_entity_id, job_title, national_id, city, status)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    );
    $stmt->execute([$fullName, $email, $phone, $hash, $role, $entityId, $jobTitle ?: null, $nationalId ?: null, $city ?: null, $status]);
    $newId = (int)$pdo->lastInsertId();

    log_activity($pdo, (int)$admin['id'], 'إضافة_مستخدم', 'users', $newId, "إنشاء حساب {$fullName} بدور {$role}");
    json_response(['success' => true, 'message' => 'تم إضافة المستخدم بنجاح.', 'id' => $newId], 201);
}

if ($method === 'PUT') {
    $id = (int)($input['id'] ?? 0);
    if ($id <= 0) {
        json_response(['success' => false, 'message' => 'معرف المستخدم غير صالح.'], 422);
    }

    $existing = $pdo->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
    $existing->execute([$id]);
    $target = $existing->fetch();
    if (!$target) {
        json_response(['success' => false, 'message' => 'المستخدم غير موجود.'], 404);
    }

    $fullName = clean_string($input['full_name'] ?? '', 160);
    $email = mb_strtolower(clean_string($input['email'] ?? '', 180), 'UTF-8');
    $phone = clean_string($input['phone'] ?? '', 40);
    $role = clean_string($input['role'] ?? $target['role'], 30);
    $entityId = !empty($input['financing_entity_id']) ? (int)$input['financing_entity_id'] : null;
    $jobTitle = clean_string($input['job_title'] ?? '', 120);
    $nationalId = clean_string($input['national_id'] ?? '', 30);
    $city = clean_string($input['city'] ?? '', 100);
    $status = ($input['status'] ?? 'active') === 'inactive' ? 'inactive' : 'active';
    $password = (string)($input['password'] ?? '');

    if ($id === (int)$admin['id'] && ($role !== 'admin' || $status !== 'active')) {
        json_response(['success' => false, 'message' => 'لا يمكنك تعطيل حسابك الحالي أو تغيير دورك أثناء تسجيل الدخول.'], 422);
    }

    if ($fullName === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || $phone === '') {
        json_response(['success' => false, 'message' => 'يرجى التحقق من الاسم والبريد الإلكتروني ورقم الهاتف.'], 422);
    }
    if (!in_array($role, array_keys(get_role_labels()), true)) {
        json_response(['success' => false, 'message' => 'الدور الوظيفي غير صالح.'], 422);
    }
    if ($role === 'entity_rep' && !$entityId) {
        json_response(['success' => false, 'message' => 'يجب اختيار جهة التمويل المرتبطة بممثل الجهة.'], 422);
    }
    if ($role !== 'entity_rep') {
        $entityId = null;
    }

    $dup = $pdo->prepare('SELECT id FROM users WHERE email = ? AND id != ? LIMIT 1');
    $dup->execute([$email, $id]);
    if ($dup->fetchColumn()) {
        json_response(['success' => false, 'message' => 'البريد الإلكتروني مسجل لحساب آخر.'], 409);
    }

    if ($password !== '') {
        $passErr = validate_strong_password($password);
        if ($passErr !== null) {
            json_response(['success' => false, 'message' => $passErr], 422);
        }
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $stmt = $pdo->prepare(
            'UPDATE users SET full_name=?, email=?, phone=?, password_hash=?, role=?, financing_entity_id=?, job_title=?, national_id=?, city=?, status=? WHERE id=?'
        );
        $stmt->execute([$fullName, $email, $phone, $hash, $role, $entityId, $jobTitle ?: null, $nationalId ?: null, $city ?: null, $status, $id]);
    } else {
        $stmt = $pdo->prepare(
            'UPDATE users SET full_name=?, email=?, phone=?, role=?, financing_entity_id=?, job_title=?, national_id=?, city=?, status=? WHERE id=?'
        );
        $stmt->execute([$fullName, $email, $phone, $role, $entityId, $jobTitle ?: null, $nationalId ?: null, $city ?: null, $status, $id]);
    }

    log_activity($pdo, (int)$admin['id'], 'تعديل_مستخدم', 'users', $id, "تعديل بيانات {$fullName} ({$role})");
    json_response(['success' => true, 'message' => 'تم تحديث بيانات المستخدم بنجاح.']);
}

if ($method === 'DELETE') {
    $id = (int)($input['id'] ?? ($_GET['id'] ?? 0));
    if ($id <= 0) {
        json_response(['success' => false, 'message' => 'معرف المستخدم غير صالح.'], 422);
    }
    if ($id === (int)$admin['id']) {
        json_response(['success' => false, 'message' => 'لا يمكن حذف حساب المدير المسجل حاليًا.'], 422);
    }

    try {
        $stmt = $pdo->prepare('DELETE FROM users WHERE id = ?');
        $stmt->execute([$id]);
        if ($stmt->rowCount() === 0) {
            json_response(['success' => false, 'message' => 'المستخدم غير موجود.'], 404);
        }
        log_activity($pdo, (int)$admin['id'], 'حذف_مستخدم', 'users', $id, "حذف المستخدم رقم {$id}");
        json_response(['success' => true, 'message' => 'تم حذف الحساب بنجاح.']);
    } catch (PDOException $e) {
        json_response(['success' => false, 'message' => 'تعذر حذف المستخدم لارتباطه بسجلات تمويل أو قرارات قائمة؛ يمكنك تعطيل الحساب بدلًا من حذفه.'], 409);
    }
}

json_response(['success' => false, 'message' => 'طريقة الطلب غير مدعومة.'], 405);
