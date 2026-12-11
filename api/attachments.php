<?php
/**
 * API مرفقات ومستندات طلبات التمويل (محمية بالصلاحيات على مستوى الصفوف)
 */

declare(strict_types=1);

require_once __DIR__ . '/../includes/auth.php';

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
require_api_csrf();

$user = require_api_auth();
$pdo = get_db();
$uploadDir = UPLOAD_BASE_DIR . '/requests';

if (!is_dir($uploadDir)) {
    mkdir($uploadDir, 0750, true);
}

if ($method === 'GET') {
    if (!empty($_GET['download'])) {
        $attId = (int)$_GET['download'];
        $stmt = $pdo->prepare('SELECT * FROM request_attachments WHERE id = ? LIMIT 1');
        $stmt->execute([$attId]);
        $att = $stmt->fetch();
        if (!$att || !fetch_authorized_request($pdo, (int)$att['funding_request_id'], $user)) {
            http_response_code(403);
            exit('غير مصرح بالوصول لهذا الملف.');
        }
        $filePath = resolve_safe_upload_path($uploadDir, (string)$att['stored_name']);
        if ($filePath === null || !is_file($filePath)) {
            http_response_code(404);
            exit('الملف غير موجود.');
        }
        send_secure_download_headers((string)$att['mime_type'], (string)$att['original_name'], (int)filesize($filePath));
        readfile($filePath);
        exit;
    }

    $requestId = (int)($_GET['request_id'] ?? 0);
    if ($requestId <= 0 || !fetch_authorized_request($pdo, $requestId, $user)) {
        json_response(['success' => false, 'message' => 'طلب التمويل غير موجود أو غير مصرح لك بعرض مرفقاته.'], 403);
    }

    $stmt = $pdo->prepare(
        'SELECT ra.id, ra.funding_request_id, ra.uploaded_by, ra.title, ra.original_name, ra.mime_type, ra.file_size, ra.created_at,
                u.full_name AS uploaded_by_name
         FROM request_attachments ra
         INNER JOIN users u ON u.id = ra.uploaded_by
         WHERE ra.funding_request_id = ?
         ORDER BY ra.id DESC'
    );
    $stmt->execute([$requestId]);
    json_response(['success' => true, 'attachments' => $stmt->fetchAll()]);
}

$input = get_json_input();

if ($method === 'POST') {
    if (!in_array($user['role'], ['admin', 'project_owner', 'analyst'], true)) {
        json_response(['success' => false, 'message' => 'غير مصرح لك برفع مرفقات.'], 403);
    }

    $requestId = (int)($input['funding_request_id'] ?? 0);
    $req = fetch_authorized_request($pdo, $requestId, $user);
    if (!$req) {
        json_response(['success' => false, 'message' => 'طلب التمويل غير موجود أو غير مصرح لك برفع مرفقات له.'], 403);
    }

    $title = clean_string($input['title'] ?? '', 180);
    $originalName = clean_string($input['file_name'] ?? '', 255);
    $b64 = (string)($input['content_base64'] ?? '');

    if ($title === '' || $originalName === '' || $b64 === '') {
        json_response(['success' => false, 'message' => 'يرجى إدخال عنوان المستند واختيار الملف.'], 422);
    }

    if (str_contains($b64, ',')) {
        $b64 = explode(',', $b64, 2)[1];
    }
    $binary = base64_decode($b64, true);
    if ($binary === false || strlen($binary) === 0) {
        json_response(['success' => false, 'message' => 'محتوى الملف غير صالح.'], 422);
    }
    if (strlen($binary) > 5 * 1024 * 1024) {
        json_response(['success' => false, 'message' => 'الحد الأقصى لحجم الملف المرفق هو 5 ميجابايت.'], 422);
    }

    $ext = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
    $verifiedMime = validate_upload_binary($binary, $ext);
    if ($verifiedMime === null) {
        json_response(['success' => false, 'message' => 'محتوى الملف لا يطابق الأنواع المسموحة فقط: PDF, PNG, JPG, WEBP.'], 422);
    }

    $storedName = sprintf('req_%d_%s.%s', $requestId, bin2hex(random_bytes(8)), $ext);
    file_put_contents($uploadDir . DIRECTORY_SEPARATOR . $storedName, $binary);

    $stmt = $pdo->prepare(
        'INSERT INTO request_attachments (funding_request_id, uploaded_by, title, original_name, stored_name, mime_type, file_size)
         VALUES (?, ?, ?, ?, ?, ?, ?)'
    );
    $stmt->execute([$requestId, (int)$user['id'], $title, $originalName, $storedName, $verifiedMime, strlen($binary)]);
    $attId = (int)$pdo->lastInsertId();

    log_activity($pdo, (int)$user['id'], 'رفع_مستند', 'request_attachments', $attId, "رفع مستند {$title} للطلب {$req['request_code']}");
    json_response(['success' => true, 'message' => 'تم رفع المستند وإرفاقه بالطلب بنجاح.', 'id' => $attId], 201);
}

if ($method === 'DELETE') {
    $id = (int)($input['id'] ?? ($_GET['id'] ?? 0));
    $stmt = $pdo->prepare('SELECT * FROM request_attachments WHERE id = ? LIMIT 1');
    $stmt->execute([$id]);
    $att = $stmt->fetch();
    if (!$att) {
        json_response(['success' => false, 'message' => 'المرفق غير موجود.'], 404);
    }
    if ($user['role'] !== 'admin' && (int)$att['uploaded_by'] !== (int)$user['id']) {
        json_response(['success' => false, 'message' => 'يمكن حذف المرفق بواسطة رافع الملف أو مدير النظام فقط.'], 403);
    }

    $filePath = resolve_safe_upload_path($uploadDir, (string)$att['stored_name']);
    if ($filePath !== null && is_file($filePath)) {
        @unlink($filePath);
    }
    $pdo->prepare('DELETE FROM request_attachments WHERE id = ?')->execute([$id]);
    log_activity($pdo, (int)$user['id'], 'حذف_مستند', 'request_attachments', $id, "حذف المستند {$att['title']}");
    json_response(['success' => true, 'message' => 'تم حذف المرفق بنجاح.']);
}

json_response(['success' => false, 'message' => 'طريقة الطلب غير مدعومة.'], 405);
