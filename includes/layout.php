<?php
/**
 * القالب الموحد لواجهة Modern Fintech Dashboard (RTL)
 */

declare(strict_types=1);

require_once __DIR__ . '/auth.php';

function render_layout_start(string $pageTitle, string $activePage, array $user): void
{
    $roleLabels = get_role_labels();
    $roleLabel = $roleLabels[$user['role']] ?? $user['role'];
    $csrf = get_csrf_token();

    $navItems = [
        ['id' => 'dashboard', 'href' => 'dashboard.php', 'label' => 'لوحة التحكم', 'icon' => '📊', 'roles' => ['admin', 'project_owner', 'analyst', 'entity_rep']],
        ['id' => 'owners',    'href' => 'owners.php',    'label' => 'أصحاب المشروعات', 'icon' => '👥', 'roles' => ['admin', 'analyst']],
        ['id' => 'kyc',       'href' => 'kyc.php',       'label' => 'الملف القانوني والبنكي', 'icon' => '🪪', 'roles' => ['admin', 'project_owner', 'analyst', 'entity_rep']],
        ['id' => 'projects',  'href' => 'projects.php',  'label' => 'المشروعات', 'icon' => '🏢', 'roles' => ['admin', 'project_owner', 'analyst', 'entity_rep']],
        ['id' => 'revenues',  'href' => 'revenues.php',  'label' => 'الإيرادات', 'icon' => '💵', 'roles' => ['admin', 'project_owner', 'analyst']],
        ['id' => 'expenses',  'href' => 'expenses.php',  'label' => 'المصروفات', 'icon' => '🧾', 'roles' => ['admin', 'project_owner', 'analyst']],
        ['id' => 'requests',  'href' => 'requests.php',  'label' => 'طلبات التمويل', 'icon' => '💼', 'roles' => ['admin', 'project_owner', 'analyst', 'entity_rep']],
        ['id' => 'analysis',  'href' => 'analysis.php',  'label' => 'التحليل المالي', 'icon' => '📈', 'roles' => ['admin', 'project_owner', 'analyst', 'entity_rep']],
        ['id' => 'decisions', 'href' => 'decisions.php', 'label' => 'قرارات التمويل', 'icon' => '⚖️', 'roles' => ['admin', 'project_owner', 'analyst', 'entity_rep']],
        ['id' => 'repayments','href' => 'repayments.php','label' => 'متابعة سداد الأقساط', 'icon' => '💳', 'roles' => ['admin', 'project_owner', 'analyst', 'entity_rep']],
        ['id' => 'entities',  'href' => 'entities.php',  'label' => 'جهات التمويل', 'icon' => '🏦', 'roles' => ['admin', 'project_owner', 'analyst', 'entity_rep']],
        ['id' => 'reports',   'href' => 'reports.php',   'label' => 'التقارير والتصدير', 'icon' => '📑', 'roles' => ['admin', 'project_owner', 'analyst', 'entity_rep']],
        ['id' => 'profile',   'href' => 'profile.php',   'label' => 'الملف الشخصي', 'icon' => '👤', 'roles' => ['admin', 'project_owner', 'analyst', 'entity_rep']],
        ['id' => 'users',     'href' => 'users.php',     'label' => 'المستخدمون والصلاحيات', 'icon' => '🔐', 'roles' => ['admin']],
    ];
    ?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="<?= e($csrf) ?>">
    <title><?= e($pageTitle) ?> | <?= e(APP_SHORT_NAME) ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
    <script>
        window.APP_USER = <?= json_encode([
            'id' => (int)$user['id'],
            'full_name' => $user['full_name'],
            'role' => $user['role'],
            'financing_entity_id' => $user['financing_entity_id'] ? (int)$user['financing_entity_id'] : null,
            'financing_entity_name' => $user['financing_entity_name'] ?? null,
        ], JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
        window.CSRF_TOKEN = <?= json_encode($csrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
    </script>
</head>
<body class="app-body">
    <div id="toast-container" class="toast-container" aria-live="polite"></div>

    <div class="app-shell">
        <aside id="sidebar" class="sidebar">
            <div class="sidebar-brand">
                <a href="dashboard.php" class="brand-logo">
                    <span class="brand-mark">ت</span>
                    <div>
                        <strong>تمويلك</strong>
                        <small>تحليل تمويل المشروعات</small>
                    </div>
                </a>
                <button type="button" id="closeSidebarBtn" class="icon-btn mobile-only" aria-label="إغلاق القائمة">✕</button>
            </div>

            <div class="sidebar-user-box">
                <div class="user-avatar"><?= e(mb_substr($user['full_name'], 0, 1, 'UTF-8')) ?></div>
                <div class="user-meta">
                    <strong><?= e($user['full_name']) ?></strong>
                    <span class="role-pill role-<?= e($user['role']) ?>"><?= e($roleLabel) ?></span>
                    <?php if (!empty($user['financing_entity_name'])): ?>
                        <small class="entity-sub"><?= e($user['financing_entity_name']) ?></small>
                    <?php endif; ?>
                </div>
            </div>

            <nav class="sidebar-nav" aria-label="القائمة الرئيسية">
                <?php foreach ($navItems as $item): ?>
                    <?php if (in_array($user['role'], $item['roles'], true)): ?>
                        <a href="<?= e($item['href']) ?>"
                           class="nav-link <?= $activePage === $item['id'] ? 'active' : '' ?>">
                            <span class="nav-icon"><?= $item['icon'] ?></span>
                            <span><?= e($item['label']) ?></span>
                        </a>
                    <?php endif; ?>
                <?php endforeach; ?>
            </nav>

            <div class="sidebar-footer">
                <a href="index.php" class="nav-link subtle">
                    <span class="nav-icon">🌐</span>
                    <span>الصفحة التعريفية</span>
                </a>
                <form method="post" action="logout.php" style="margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
                    <button type="submit" class="nav-link danger-link" style="width:100%;background:none;border:none;cursor:pointer;text-align:right;font:inherit;">
                        <span class="nav-icon">🚪</span>
                        <span>تسجيل الخروج</span>
                    </button>
                </form>
            </div>
        </aside>

        <div id="sidebarOverlay" class="sidebar-overlay"></div>

        <div class="main-wrapper">
            <header class="topbar">
                <div class="topbar-right">
                    <button type="button" id="openSidebarBtn" class="icon-btn mobile-only" aria-label="فتح القائمة">☰</button>
                    <div>
                        <h1 class="page-heading"><?= e($pageTitle) ?></h1>
                        <p class="page-subheading"><?= e(APP_NAME) ?></p>
                    </div>
                </div>
                <div class="topbar-actions">
                    <span class="date-chip">📅 <?= date('Y-m-d') ?></span>
                    <div class="notif-wrapper">
                        <button type="button" id="notifBellBtn" class="notif-btn" aria-label="الإشعارات">
                            🔔
                            <span id="notifBadge" class="notif-badge">0</span>
                        </button>
                        <div id="notifDropdown" class="notif-dropdown">
                            <div class="notif-header">
                                <strong>الإشعارات</strong>
                                <button type="button" class="btn btn-sm" style="color:#93c5fd;padding:2px 6px;" onclick="App.markAllNotificationsRead()">تحديد الكل كمقروء</button>
                            </div>
                            <div id="notifList" class="notif-list">
                                <div style="padding:16px;text-align:center;color:var(--text-muted);font-size:13px;">جاري التحميل...</div>
                            </div>
                        </div>
                    </div>
                    <a href="requests.php" class="btn btn-sm btn-outline">طلبات التمويل</a>
                    <form method="post" action="logout.php" style="display:inline;margin:0;">
                        <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
                        <button type="submit" class="btn btn-sm btn-danger-outline">خروج</button>
                    </form>
                </div>
            </header>

            <main class="main-content">
    <?php
}

function render_layout_end(array $extraScripts = []): void
{
    ?>
            </main>

            <footer class="app-footer">
                <span>© <?= date('Y') ?> <?= e(APP_NAME) ?> — جميع المؤشرات الحسابية استرشادية لدعم القرار</span>
                <span>الإصدار <?= e(APP_VERSION) ?></span>
            </footer>
        </div>
    </div>

    <script src="assets/js/app.js"></script>
    <?php foreach ($extraScripts as $script): ?>
        <?php if (is_array($script)): ?>
            <script src="<?= e($script['src']) ?>"<?php if (!empty($script['integrity'])): ?> integrity="<?= e($script['integrity']) ?>" crossorigin="anonymous"<?php endif; ?>></script>
        <?php else: ?>
            <script src="<?= e($script) ?>"></script>
        <?php endif; ?>
    <?php endforeach; ?>
</body>
</html>
    <?php
}
