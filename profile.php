<?php
declare(strict_types=1);
require_once __DIR__ . '/includes/layout.php';
$user = require_login();
render_layout_start('الملف الشخصي وإعدادات الأمان', 'profile', $user);
?>

<div class="charts-grid">
    <div class="card">
        <div class="card-header">
            <h2 class="card-title">البيانات الشخصية والتواصل</h2>
        </div>
        <div class="card-body">
            <form id="profileForm" class="form-grid">
                <div class="form-group full">
                    <label class="form-label">الاسم الكامل *</label>
                    <input type="text" id="profName" class="form-control" required>
                </div>
                <div class="form-group">
                    <label class="form-label">البريد الإلكتروني</label>
                    <input type="email" id="profEmail" class="form-control" readonly style="background:var(--bg-subtle);">
                </div>
                <div class="form-group">
                    <label class="form-label">رقم الهاتف *</label>
                    <input type="text" id="profPhone" class="form-control" required>
                </div>
                <div class="form-group">
                    <label class="form-label">المدينة / المحافظة</label>
                    <input type="text" id="profCity" class="form-control">
                </div>
                <div class="form-group">
                    <label class="form-label">المسمى الوظيفي</label>
                    <input type="text" id="profJob" class="form-control">
                </div>
                <div class="form-group full">
                    <label class="form-label">الرقم القومي / الهوية</label>
                    <input type="text" id="profNationalId" class="form-control">
                </div>
                <div class="form-group full" style="align-items:flex-end;">
                    <button type="submit" class="btn btn-primary">حفظ التعديلات</button>
                </div>
            </form>
        </div>
    </div>

    <div class="card">
        <div class="card-header">
            <h2 class="card-title">تغيير كلمة المرور</h2>
        </div>
        <div class="card-body">
            <form id="passwordForm" class="form-grid">
                <div class="form-group full">
                    <label class="form-label">كلمة المرور الحالية *</label>
                    <input type="password" id="currPass" class="form-control" required>
                </div>
                <div class="form-group full">
                    <label class="form-label">كلمة المرور الجديدة (8 أحرف فأكثر بأحرف وأرقام) *</label>
                    <input type="password" id="newPass" class="form-control" required minlength="8">
                </div>
                <div class="form-group full">
                    <label class="form-label">تأكيد كلمة المرور الجديدة *</label>
                    <input type="password" id="confPass" class="form-control" required minlength="8">
                </div>
                <div class="form-group full" style="align-items:flex-end;">
                    <button type="submit" class="btn btn-navy">تحديث كلمة المرور</button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
async function loadProfile() {
    try {
        const res = await App.api('api/profile.php');
        const p = res.profile;
        document.getElementById('profName').value = p.full_name || '';
        document.getElementById('profEmail').value = p.email || '';
        document.getElementById('profPhone').value = p.phone || '';
        document.getElementById('profCity').value = p.city || '';
        document.getElementById('profJob').value = p.job_title || '';
        document.getElementById('profNationalId').value = p.national_id || '';
    } catch (err) {
        App.toast(err.message, 'error');
    }
}

document.addEventListener('DOMContentLoaded', () => {
    loadProfile();

    document.getElementById('profileForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const res = await App.api('api/profile.php', {
                method: 'PUT',
                body: {
                    action: 'update_profile',
                    full_name: document.getElementById('profName').value,
                    phone: document.getElementById('profPhone').value,
                    city: document.getElementById('profCity').value,
                    job_title: document.getElementById('profJob').value,
                    national_id: document.getElementById('profNationalId').value,
                }
            });
            App.toast(res.message);
        } catch (err) {
            App.toast(err.message, 'error');
        }
    });

    document.getElementById('passwordForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const res = await App.api('api/profile.php', {
                method: 'PUT',
                body: {
                    action: 'change_password',
                    current_password: document.getElementById('currPass').value,
                    new_password: document.getElementById('newPass').value,
                    confirm_password: document.getElementById('confPass').value,
                }
            });
            if (res.csrf_token) {
                window.CSRF_TOKEN = res.csrf_token;
                const meta = document.querySelector('meta[name="csrf-token"]');
                if (meta) meta.setAttribute('content', res.csrf_token);
            }
            App.toast(res.message);
            document.getElementById('passwordForm').reset();
        } catch (err) {
            App.toast(err.message, 'error');
        }
    });
});
</script>

<?php render_layout_end(); ?>
