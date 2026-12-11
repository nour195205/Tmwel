<?php
/**
 * موجه أمان لخادم PHP المدمج (php -S localhost:8000 router.php)
 * يمنع الوصول المباشر عبر HTTP إلى المجلدات والملفات الحساسة التي يحجبها Apache/.htaccess
 */

declare(strict_types=1);

$uriPath = rawurldecode((string)parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH));
$normalized = '/' . ltrim(str_replace('\\', '/', $uriPath), '/');

// حظر المجلدات الحساسة والملفات المخفية وملفات التهيئة/الكود غير العامة
if (preg_match('#^/(uploads|database|config|includes|\.)(/|$)#i', $normalized)
    || preg_match('#^/(server\.js|start-server\.bat|Dockerfile|router\.php)$#i', $normalized)
    || preg_match('#\.(sql|md|json|bat|log|env|htaccess)$#i', $normalized)
) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo '403 Forbidden';
    exit;
}

$target = __DIR__ . $normalized;
if ($normalized !== '/' && is_file($target)) {
    // السماح لخادم PHP المدمج بتقديم الملفات الثابتة داخل /assets/ وصفحات PHP العامة
    return false;
}

if ($normalized === '/' || $normalized === '') {
    require __DIR__ . '/index.php';
    exit;
}

http_response_code(404);
header('Content-Type: text/plain; charset=utf-8');
echo '404 Not Found';
