<?php
/**
 * API رسائل التواصل (الإرسال متاح للزوار، والإدارة مقتصرة على مدير النظام)
 */

declare(strict_types=1);

require_once __DIR__ . '/../includes/auth.php';

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
$pdo = get_db();

if ($method === 'POST') {
    require_api_csrf();
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
    if (!check_rate_limit('contact_ip', $ip, 5, 900)) {
        json_response(['success' => false, 'message' => 'تم إرسال عدة رسائل مؤخرًا. يرجى المحاولة مجددًا بعد 15 دقيقة.'], 429);
    }

    $input = get_json_input();
    $name = clean_string($input['name'] ?? '', 150);
    $email = mb_strtolower(clean_string($input['email'] ?? '', 180), 'UTF-8');
    $phone = clean_string($input['phone'] ?? '', 40);
    $subject = clean_string($input['subject'] ?? '', 180);
    $message = clean_string($input['message'] ?? '', 3000);

    if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || $subject === '' || $message === '') {
        json_response(['success' => false, 'message' => 'يرجى إدخال الاسم والبريد الإلكتروني الصحيح والموضوع ونص الرسالة.'], 422);
    }

    $stmt = $pdo->prepare(
        'INSERT INTO contact_messages (name, email, phone, subject, message) VALUES (?, ?, ?, ?, ?)'
    );
    $stmt->execute([$name, $email, $phone ?: null, $subject, $message]);
    $msgId = (int)$pdo->lastInsertId();

    notify_role($pdo, 'admin', "رسالة تواصل جديدة: {$subject}", "مرسلة من {$name} ({$email}).", 'users.php#contactMessagesCard');
    json_response(['success' => true, 'message' => 'تم استلام رسالتك بنجاح، سيتواصل معك فريق المنصة قريبًا.', 'id' => $msgId], 201);
}

require_api_csrf();
$admin = require_api_auth(['admin']);

if ($method === 'GET') {
    $stmt = $pdo->query('SELECT * FROM contact_messages ORDER BY id DESC LIMIT 100');
    json_response(['success' => true, 'messages' => $stmt->fetchAll()]);
}

if ($method === 'PUT') {
    $input = get_json_input();
    $id = (int)($input['id'] ?? 0);
    $pdo->prepare('UPDATE contact_messages SET is_read = 1 WHERE id = ?')->execute([$id]);
    json_response(['success' => true, 'message' => 'تم تحديد الرسالة كمقروءة.']);
}

if ($method === 'DELETE') {
    $input = get_json_input();
    $id = (int)($input['id'] ?? ($_GET['id'] ?? 0));
    $pdo->prepare('DELETE FROM contact_messages WHERE id = ?')->execute([$id]);
    json_response(['success' => true, 'message' => 'تم حذف الرسالة بنجاح.']);
}

json_response(['success' => false, 'message' => 'طريقة الطلب غير مدعومة.'], 405);
