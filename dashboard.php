<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/layout.php';
$user = require_login();
render_layout_start('لوحة التحكم الرئيسية', 'dashboard', $user);
?>

<div class="kpi-grid">
    <div class="kpi-card kpi-navy">
        <div class="kpi-label"><span>إجمالي المشروعات</span><span>🏢</span></div>
        <div class="kpi-value" id="kpiProjects">0</div>
        <div class="kpi-sub">المشروعات ضمن نطاق صلاحياتك</div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label"><span>إجمالي طلبات التمويل</span><span>💼</span></div>
        <div class="kpi-value" id="kpiRequests">0</div>
        <div class="kpi-sub">كافة الطلبات المسجلة</div>
    </div>
    <div class="kpi-card kpi-amber">
        <div class="kpi-label"><span>طلبات قيد المراجعة</span><span>⏳</span></div>
        <div class="kpi-value" id="kpiInReview">0</div>
        <div class="kpi-sub">جديد / قيد الدراسة / تم التحليل</div>
    </div>
    <div class="kpi-card kpi-green">
        <div class="kpi-label"><span>الطلبات المقبولة</span><span>✅</span></div>
        <div class="kpi-value" id="kpiApproved">0</div>
        <div class="kpi-sub">موافقة نهائية أو مشروطة</div>
    </div>
    <div class="kpi-card kpi-red">
        <div class="kpi-label"><span>الطلبات المرفوضة</span><span>❌</span></div>
        <div class="kpi-value" id="kpiRejected">0</div>
        <div class="kpi-sub">طلبات لم تستوفِ الشروط</div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label"><span>إجمالي مبالغ التمويل المطلوبة</span><span>💰</span></div>
        <div class="kpi-value" id="kpiTotalAmount" style="font-size:21px;">0.00 ج.م</div>
        <div class="kpi-sub">إجمالي التمويل المطلوب بالطلبات</div>
    </div>
</div>

<div class="charts-grid">
    <div class="card">
        <div class="card-header">
            <h2 class="card-title">توزيع طلبات التمويل حسب الحالة</h2>
        </div>
        <div class="card-body">
            <div class="chart-box"><canvas id="statusChart"></canvas></div>
        </div>
    </div>

    <div class="card">
        <div class="card-header">
            <h2 class="card-title">مقارنة الإيرادات والتكاليف وصافي الربح للمشروعات</h2>
        </div>
        <div class="card-body">
            <div class="chart-box"><canvas id="financeChart"></canvas></div>
        </div>
    </div>
</div>

<div class="card">
    <div class="card-header">
        <h2 class="card-title">أحدث طلبات التمويل</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <?php if (in_array($user['role'], ['admin', 'project_owner'], true)): ?>
                <a href="requests.php" class="btn btn-sm btn-primary">+ تقديم طلب تمويل</a>
            <?php endif; ?>
            <?php if (in_array($user['role'], ['admin', 'analyst'], true)): ?>
                <a href="analysis.php" class="btn btn-sm btn-navy">شاشة التحليل المالي</a>
            <?php endif; ?>
            <a href="reports.php" class="btn btn-sm btn-outline">التقارير والتصدير</a>
        </div>
    </div>
    <div class="card-body">
        <div class="table-responsive">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>رقم الطلب</th>
                        <th>المشروع</th>
                        <th>صاحب المشروع</th>
                        <th>جهة التمويل</th>
                        <th>مبلغ التمويل</th>
                        <th>تاريخ التقديم</th>
                        <th>الحالة</th>
                    </tr>
                </thead>
                <tbody id="recentRequestsBody">
                    <tr><td colspan="7" style="text-align:center;">جاري التحميل...</td></tr>
                </tbody>
            </table>
        </div>
    </div>
</div>

<?php
render_layout_end([
    [
        'src'       => 'https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js',
        'integrity' => 'sha384-NrKB+u6Ts6AtkIhwPixiKTzgSKNblyhlk0Sohlgar9UHUBzai/sgnNNWWd291xqt',
    ],
    'assets/js/dashboard.js',
]);
?>
