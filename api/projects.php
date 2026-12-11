<?php
/**
 * API إدارة المشروعات الصغيرة (CRUD مقيد بالصلاحيات على مستوى الصفوف)
 */

declare(strict_types=1);

require_once __DIR__ . '/../includes/auth.php';

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
require_api_csrf();

$user = require_api_auth();
$pdo = get_db();
$role = $user['role'];

if ($method === 'GET') {
    $where = '1=1';
    $params = [];

    if ($role === 'project_owner') {
        $where = 'p.user_id = ?';
        $params[] = (int)$user['id'];
    } elseif ($role === 'analyst') {
        $where = 'p.id IN (SELECT fr2.project_id FROM funding_requests fr2 WHERE fr2.assigned_analyst_id = ? OR fr2.assigned_analyst_id IS NULL)';
        $params[] = (int)$user['id'];
    } elseif ($role === 'entity_rep') {
        $where = 'p.id IN (SELECT fr2.project_id FROM funding_requests fr2 WHERE fr2.financing_entity_id = ?)';
        $params[] = (int)($user['financing_entity_id'] ?? 0);
    }

    if (!empty($_GET['owner_id']) && in_array($role, ['admin', 'analyst'], true)) {
        $where .= ' AND p.user_id = ?';
        $params[] = (int)$_GET['owner_id'];
    }

    $stmt = $pdo->prepare(
        "SELECT p.*, u.full_name AS owner_name, u.phone AS owner_phone, u.email AS owner_email,
                COALESCE((SELECT SUM(e.amount) FROM expenses e WHERE e.project_id = p.id), 0) AS logged_expenses_total,
                COALESCE((SELECT SUM(r.amount) FROM revenues r WHERE r.project_id = p.id), 0) AS logged_revenues_total,
                (SELECT COUNT(*) FROM funding_requests fr WHERE fr.project_id = p.id) AS requests_count
         FROM projects p
         INNER JOIN users u ON u.id = p.user_id
         WHERE $where
         ORDER BY p.id DESC"
    );
    $stmt->execute($params);
    $projects = $stmt->fetchAll();

    $owners = [];
    if ($role === 'admin') {
        $owners = $pdo->query("SELECT id, full_name, email FROM users WHERE role = 'project_owner' AND status = 'active' ORDER BY full_name ASC")->fetchAll();
    }

    json_response([
        'success'  => true,
        'projects' => $projects,
        'owners'   => $owners,
    ]);
}

$input = get_json_input();

if ($method === 'POST') {
    if (!in_array($role, ['admin', 'project_owner'], true)) {
        json_response(['success' => false, 'message' => 'لا تملك صلاحية إضافة مشروعات جديدة.'], 403);
    }

    $ownerId = ($role === 'admin' && !empty($input['user_id']))
        ? (int)$input['user_id']
        : (int)$user['id'];

    $name = clean_string($input['name'] ?? '', 200);
    $description = clean_string($input['description'] ?? '', 3000);
    $sector = clean_string($input['sector'] ?? '', 120);
    $location = clean_string($input['location'] ?? '', 160);
    $establishedDate = validate_date($input['established_date'] ?? null);
    $capital = parse_decimal($input['capital'] ?? 0);
    $revenues = parse_decimal($input['revenues'] ?? 0);
    $costs = parse_decimal($input['costs'] ?? 0);
    $employees = max(1, (int)($input['employees_count'] ?? 1));
    $status = clean_string($input['status'] ?? 'active', 30);

    if (!in_array($status, array_keys(get_project_statuses()), true)) {
        $status = 'active';
    }
    if ($role === 'project_owner') {
        $status = 'active';
    }

    if ($name === '' || $description === '' || $sector === '' || $location === '' || !$establishedDate) {
        json_response(['success' => false, 'message' => 'يرجى إكمال كافة الحقول الأساسية للمشروع وتاريخ الإنشاء الصحيح.'], 422);
    }
    if ($capital < 0 || $revenues < 0 || $costs < 0) {
        json_response(['success' => false, 'message' => 'القيم المالية لا يمكن أن تكون سالبة.'], 422);
    }

    $netProfit = round($revenues - $costs, 2);

    $stmt = $pdo->prepare(
        'INSERT INTO projects (user_id, name, description, sector, location, established_date, capital, revenues, costs, net_profit, employees_count, status)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    );
    $stmt->execute([$ownerId, $name, $description, $sector, $location, $establishedDate, $capital, $revenues, $costs, $netProfit, $employees, $status]);
    $projectId = (int)$pdo->lastInsertId();

    log_activity($pdo, (int)$user['id'], 'إضافة_مشروع', 'projects', $projectId, "إضافة مشروع: {$name}");
    json_response(['success' => true, 'message' => 'تم حفظ بيانات المشروع بنجاح.', 'id' => $projectId], 201);
}

if ($method === 'PUT') {
    if (!in_array($role, ['admin', 'project_owner'], true)) {
        json_response(['success' => false, 'message' => 'لا تملك صلاحية تعديل المشروعات.'], 403);
    }

    $id = (int)($input['id'] ?? 0);
    $stmt = $pdo->prepare('SELECT * FROM projects WHERE id = ? LIMIT 1');
    $stmt->execute([$id]);
    $existing = $stmt->fetch();

    if (!$existing) {
        json_response(['success' => false, 'message' => 'المشروع غير موجود.'], 404);
    }
    if ($role === 'project_owner' && (int)$existing['user_id'] !== (int)$user['id']) {
        json_response(['success' => false, 'message' => 'غير مصرح لك بتعديل مشروع لا تملكه.'], 403);
    }

    $ownerId = ($role === 'admin' && !empty($input['user_id']))
        ? (int)$input['user_id']
        : (int)$existing['user_id'];

    $name = clean_string($input['name'] ?? '', 200);
    $description = clean_string($input['description'] ?? '', 3000);
    $sector = clean_string($input['sector'] ?? '', 120);
    $location = clean_string($input['location'] ?? '', 160);
    $establishedDate = validate_date($input['established_date'] ?? null);
    $capital = parse_decimal($input['capital'] ?? 0);
    $revenues = parse_decimal($input['revenues'] ?? 0);
    $costs = parse_decimal($input['costs'] ?? 0);
    $employees = max(1, (int)($input['employees_count'] ?? 1));
    $status = clean_string($input['status'] ?? $existing['status'], 30);

    if (!in_array($status, array_keys(get_project_statuses()), true)) {
        $status = $existing['status'];
    }
    if ($role === 'project_owner') {
        $status = $existing['status'];
    }

    if ($name === '' || $description === '' || $sector === '' || $location === '' || !$establishedDate) {
        json_response(['success' => false, 'message' => 'يرجى استيفاء جميع الحقول المطلوبة للمشروع.'], 422);
    }
    if ($capital < 0 || $revenues < 0 || $costs < 0) {
        json_response(['success' => false, 'message' => 'القيم المالية لا يمكن أن تكون سالبة.'], 422);
    }

    $netProfit = round($revenues - $costs, 2);

    $upd = $pdo->prepare(
        'UPDATE projects
         SET user_id=?, name=?, description=?, sector=?, location=?, established_date=?,
             capital=?, revenues=?, costs=?, net_profit=?, employees_count=?, status=?
         WHERE id=?'
    );
    $upd->execute([$ownerId, $name, $description, $sector, $location, $establishedDate, $capital, $revenues, $costs, $netProfit, $employees, $status, $id]);

    log_activity($pdo, (int)$user['id'], 'تعديل_مشروع', 'projects', $id, "تعديل بيانات المشروع: {$name}");
    json_response(['success' => true, 'message' => 'تم تحديث بيانات المشروع بنجاح.']);
}

if ($method === 'DELETE') {
    if (!in_array($role, ['admin', 'project_owner'], true)) {
        json_response(['success' => false, 'message' => 'لا تملك صلاحية حذف المشروعات.'], 403);
    }

    $id = (int)($input['id'] ?? ($_GET['id'] ?? 0));
    $stmt = $pdo->prepare('SELECT * FROM projects WHERE id = ? LIMIT 1');
    $stmt->execute([$id]);
    $existing = $stmt->fetch();

    if (!$existing) {
        json_response(['success' => false, 'message' => 'المشروع غير موجود.'], 404);
    }
    if ($role === 'project_owner' && (int)$existing['user_id'] !== (int)$user['id']) {
        json_response(['success' => false, 'message' => 'غير مصرح لك بحذف مشروع لا تملكه.'], 403);
    }

    // منع حذف أي مشروع مرتبط بطلبات أو عقود تمويل حفاظًا على السجلات المالية والأقساط
    $reqChk = $pdo->prepare('SELECT COUNT(*) FROM funding_requests WHERE project_id = ?');
    $reqChk->execute([$id]);
    if ((int)$reqChk->fetchColumn() > 0) {
        json_response([
            'success' => false,
            'message' => 'لا يمكن حذف مشروع مرتبط بطلبات أو عقود تمويل حفاظًا على السجلات المالية وجدول الأقساط؛ يمكنك أرشفة المشروع بدلًا من حذفه.',
        ], 409);
    }

    try {
        $del = $pdo->prepare('DELETE FROM projects WHERE id = ?');
        $del->execute([$id]);
    } catch (PDOException $e) {
        json_response(['success' => false, 'message' => 'تعذر حذف المشروع لارتباطه بسجلات مالية قائمة.'], 409);
    }

    log_activity($pdo, (int)$user['id'], 'حذف_مشروع', 'projects', $id, "حذف المشروع: {$existing['name']}");
    json_response(['success' => true, 'message' => 'تم حذف المشروع بنجاح.']);
}

json_response(['success' => false, 'message' => 'طريقة الطلب غير مدعومة.'], 405);
