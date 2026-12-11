<?php
/**
 * تسجيل الخروج الآمن
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';

if (strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST'
    || !verify_csrf_token($_POST['csrf_token'] ?? null)) {
    header('Location: ' . (current_user() ? 'dashboard.php' : 'login.php'));
    exit;
}

$user = current_user();
if ($user) {
    try {
        log_activity(get_db(), (int)$user['id'], 'تسجيل_خروج', 'users', (int)$user['id'], 'تسجيل خروج المستخدم');
    } catch (Throwable $e) {
    }
}

logout_user();
header('Location: login.php');
exit;
