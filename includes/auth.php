<?php
/**
 * إدارة الجلسات الآمنة، حماية CSRF، والتحقق الفعلي من الصلاحيات (RBAC)
 */

declare(strict_types=1);

require_once __DIR__ . '/functions.php';

function is_https_request(): bool
{
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https'
        || str_contains(strtolower((string)($_SERVER['HTTP_CF_VISITOR'] ?? '')), '"https"');
}

function send_security_headers(): void
{
    if (PHP_SAPI === 'cli' || headers_sent()) {
        return;
    }
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
    header(
        "Content-Security-Policy: default-src 'self'; "
        . "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        . "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        . "font-src 'self' https://fonts.gstatic.com data:; "
        . "img-src 'self' data: blob:; "
        . "connect-src 'self'; "
        . "frame-ancestors 'none'; "
        . "base-uri 'self'; "
        . "form-action 'self'"
    );
    if (is_https_request()) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
}

send_security_headers();

function start_secure_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    $isHttps = is_https_request();
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_strict_mode', '1');

    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    session_start();
}

function get_csrf_token(): string
{
    start_secure_session();
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verify_csrf_token(?string $token): bool
{
    start_secure_session();
    if (empty($_SESSION['csrf_token']) || empty($token)) {
        return false;
    }
    return hash_equals($_SESSION['csrf_token'], $token);
}

function require_api_csrf(): void
{
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if (in_array($method, ['GET', 'HEAD', 'OPTIONS'], true)) {
        return;
    }

    $headerToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    $bodyToken = $_POST['csrf_token'] ?? '';
    $token = $headerToken !== '' ? $headerToken : $bodyToken;

    if ($token === '') {
        $raw = file_get_contents('php://input');
        if ($raw) {
            $decoded = json_decode($raw, true);
            if (is_array($decoded) && !empty($decoded['csrf_token'])) {
                $token = (string)$decoded['csrf_token'];
            }
        }
    }

    if (!verify_csrf_token($token)) {
        json_response([
            'success' => false,
            'message' => 'انتهت صلاحية رمز الأمان (CSRF)، يرجى تحديث الصفحة والمحاولة مجددًا.',
        ], 419);
    }
}

function current_user(): ?array
{
    start_secure_session();
    if (empty($_SESSION['user_id'])) {
        return null;
    }

    static $cachedUser = null;
    if ($cachedUser !== null && (int)$cachedUser['id'] === (int)$_SESSION['user_id']) {
        return $cachedUser;
    }

    try {
        $pdo = get_db();
        $stmt = $pdo->prepare(
            'SELECT u.id, u.full_name, u.email, u.phone, u.role, u.financing_entity_id,
                    u.job_title, u.city, u.status, fe.name AS financing_entity_name
             FROM users u
             LEFT JOIN financing_entities fe ON fe.id = u.financing_entity_id
             WHERE u.id = ? LIMIT 1'
        );
        $stmt->execute([(int)$_SESSION['user_id']]);
        $user = $stmt->fetch();

        if (!$user || $user['status'] !== 'active') {
            logout_user();
            return null;
        }

        $_SESSION['user_role'] = $user['role'];
        $_SESSION['user_name'] = $user['full_name'];
        $cachedUser = $user;
        return $user;
    } catch (Throwable $e) {
        return null;
    }
}

function login_user(array $user): void
{
    start_secure_session();
    session_regenerate_id(true);
    $_SESSION['user_id'] = (int)$user['id'];
    $_SESSION['user_role'] = $user['role'];
    $_SESSION['user_name'] = $user['full_name'];
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function logout_user(): void
{
    start_secure_session();
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            $params['secure'],
            $params['httponly']
        );
    }
    session_destroy();
}

function require_login(): array
{
    $user = current_user();
    if (!$user) {
        header('Location: login.php');
        exit;
    }
    return $user;
}

function require_role(array $allowedRoles): array
{
    $user = require_login();
    if (!in_array($user['role'], $allowedRoles, true)) {
        http_response_code(403);
        include __DIR__ . '/forbidden_view.php';
        exit;
    }
    return $user;
}

function require_api_auth(?array $allowedRoles = null): array
{
    $user = current_user();
    if (!$user) {
        json_response([
            'success' => false,
            'message' => 'يجب تسجيل الدخول للوصول إلى هذه الخدمة.',
        ], 401);
    }
    if ($allowedRoles !== null && !in_array($user['role'], $allowedRoles, true)) {
        json_response([
            'success' => false,
            'message' => 'ليس لديك صلاحية لتنفيذ هذا الإجراء.',
        ], 403);
    }
    return $user;
}

/**
 * التحقق من صلاحية الوصول لملف KYC لمستخدم معين على مستوى الصفوف
 */
function can_access_kyc_user(PDO $pdo, int $targetUserId, array $user): bool
{
    $role = $user['role'];
    if ($role === 'admin') {
        return true;
    }
    if ($role === 'project_owner') {
        return $targetUserId === (int)$user['id'];
    }
    if ($role === 'analyst') {
        $stmt = $pdo->prepare(
            'SELECT id FROM funding_requests
             WHERE user_id = ? AND (assigned_analyst_id = ? OR assigned_analyst_id IS NULL)
             LIMIT 1'
        );
        $stmt->execute([$targetUserId, (int)$user['id']]);
        return (bool)$stmt->fetchColumn();
    }
    if ($role === 'entity_rep' && !empty($user['financing_entity_id'])) {
        $stmt = $pdo->prepare(
            'SELECT id FROM funding_requests
             WHERE user_id = ? AND financing_entity_id = ?
             LIMIT 1'
        );
        $stmt->execute([$targetUserId, (int)$user['financing_entity_id']]);
        return (bool)$stmt->fetchColumn();
    }
    return false;
}

/**
 * التحقق من صلاحية الوصول لمشروع معين على مستوى الصفوف
 */
function can_access_project(PDO $pdo, int $projectId, array $user): bool
{
    $role = $user['role'];
    if ($role === 'admin') {
        return true;
    }
    if ($role === 'project_owner') {
        $stmt = $pdo->prepare('SELECT id FROM projects WHERE id = ? AND user_id = ?');
        $stmt->execute([$projectId, (int)$user['id']]);
        return (bool)$stmt->fetchColumn();
    }
    if ($role === 'analyst') {
        $stmt = $pdo->prepare(
            'SELECT p.id FROM projects p
             INNER JOIN funding_requests fr ON fr.project_id = p.id
             WHERE p.id = ? AND (fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL)
             LIMIT 1'
        );
        $stmt->execute([$projectId, (int)$user['id']]);
        return (bool)$stmt->fetchColumn();
    }
    if ($role === 'entity_rep' && !empty($user['financing_entity_id'])) {
        $stmt = $pdo->prepare(
            'SELECT p.id FROM projects p
             INNER JOIN funding_requests fr ON fr.project_id = p.id
             WHERE p.id = ? AND fr.financing_entity_id = ?
             LIMIT 1'
        );
        $stmt->execute([$projectId, (int)$user['financing_entity_id']]);
        return (bool)$stmt->fetchColumn();
    }
    return false;
}

/**
 * التحقق من صلاحية الوصول لطلب تمويل معين على مستوى الصفوف
 */
function fetch_authorized_request(PDO $pdo, int $requestId, array $user): ?array
{
    $stmt = $pdo->prepare(
        'SELECT fr.*, p.name AS project_name, p.user_id AS project_owner_id,
                p.revenues AS project_revenues, p.costs AS project_costs,
                p.net_profit AS project_net_profit, p.capital AS project_capital,
                fe.name AS entity_name, fe.annual_rate_percent AS entity_rate,
                fe.min_amount AS entity_min_amount, fe.max_amount AS entity_max_amount,
                fe.max_term_months AS entity_max_term,
                u.full_name AS owner_name, a.full_name AS analyst_name
         FROM funding_requests fr
         INNER JOIN projects p ON p.id = fr.project_id
         INNER JOIN financing_entities fe ON fe.id = fr.financing_entity_id
         INNER JOIN users u ON u.id = fr.user_id
         LEFT JOIN users a ON a.id = fr.assigned_analyst_id
         WHERE fr.id = ? LIMIT 1'
    );
    $stmt->execute([$requestId]);
    $req = $stmt->fetch();
    if (!$req) {
        return null;
    }

    $role = $user['role'];
    if ($role === 'admin') {
        return $req;
    }
    if ($role === 'project_owner' && (int)$req['user_id'] === (int)$user['id']) {
        return $req;
    }
    if ($role === 'analyst' && (
        (int)$req['assigned_analyst_id'] === (int)$user['id']
        || $req['assigned_analyst_id'] === null
    )) {
        return $req;
    }
    if ($role === 'entity_rep' && !empty($user['financing_entity_id'])
        && (int)$req['financing_entity_id'] === (int)$user['financing_entity_id']) {
        return $req;
    }

    return null;
}
