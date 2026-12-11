<?php
/**
 * الصفحة الرئيسية التعريفية للمنصة (تمويلك - نظام تحليل تمويل المشروعات الصغيرة وريادة الأعمال)
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/auth.php';
$user = current_user();
$csrf = get_csrf_token();
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="<?= e($csrf) ?>">
    <title><?= e(APP_NAME) ?></title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
    <style>
        .landing-nav {
            background: var(--white);
            border-bottom: 1px solid var(--border);
            padding: 16px 7%;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 14px;
        }
        .landing-links { display: flex; gap: 22px; font-weight: 700; color: var(--text-secondary); }
        .landing-links a:hover { color: var(--blue-600); }
        .landing-hero {
            background: linear-gradient(135deg, var(--navy-950) 0%, var(--navy-800) 100%);
            color: var(--white);
            padding: 68px 7%;
            display: grid;
            grid-template-columns: 1.15fr 0.85fr;
            gap: 40px;
            align-items: center;
        }
        .hero-badge {
            display: inline-block;
            background: rgba(29, 111, 232, 0.25);
            color: #93c5fd;
            padding: 6px 14px;
            border-radius: 999px;
            font-size: 13px;
            font-weight: 700;
            margin-bottom: 16px;
        }
        .landing-hero h1 { font-size: 38px; line-height: 1.45; margin-bottom: 16px; }
        .landing-hero h1 span { color: #60a5fa; }
        .landing-hero p { color: #cbd5e1; font-size: 16px; margin-bottom: 26px; }
        .hero-preview-card {
            background: var(--white);
            color: var(--text-main);
            border-radius: 18px;
            padding: 24px;
            box-shadow: 0 24px 50px rgba(0, 0, 0, 0.35);
        }
        .preview-row {
            display: flex;
            justify-content: space-between;
            padding: 10px 0;
            border-bottom: 1px solid var(--border);
            font-size: 14px;
        }
        .services-section { padding: 60px 7%; background: var(--bg-page); }
        .services-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
            gap: 18px;
            margin-top: 26px;
        }
        .service-card {
            background: var(--white);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 22px;
            box-shadow: var(--shadow-sm);
        }
        .service-card h3 { color: var(--navy-900); margin: 10px 0 8px; font-size: 17px; }
        .service-card p { color: var(--text-secondary); font-size: 13.5px; }
        @media (max-width: 900px) { .landing-hero { grid-template-columns: 1fr; } }
    </style>
</head>
<body>
    <header class="landing-nav">
        <a href="index.php" class="brand-logo">
            <span class="brand-mark">ت</span>
            <div>
                <strong style="color:var(--navy-900)">تمويلك</strong>
                <small style="color:var(--text-muted)">تحليل تمويل المشروعات الصغيرة</small>
            </div>
        </a>
        <nav class="landing-links">
            <a href="#services">القدرات الرئيسية</a>
            <a href="#roles">أدوار المستخدمين</a>
            <a href="#contact">تواصل معنا</a>
            <a href="setup.php">تهيئة قاعدة البيانات</a>
        </nav>
        <div class="topbar-actions">
            <?php if ($user): ?>
                <a href="dashboard.php" class="btn btn-primary">دخول لوحة التحكم</a>
            <?php else: ?>
                <a href="login.php" class="btn btn-outline">تسجيل الدخول</a>
                <a href="register.php" class="btn btn-primary">إنشاء حساب رائد أعمال</a>
            <?php endif; ?>
        </div>
    </header>

    <section class="landing-hero">
        <div>
            <span class="hero-badge">منصة Fintech متكاملة لدعم قرارات التمويل</span>
            <h1>تحليل مالي دقيق <span>لقرارات تمويل مبنية على البيانات</span></h1>
            <p>
                اربط مشروعاتك الصغيرة بجهات التمويل والمحللين الماليين عبر منصة واحدة لإدارة الإيرادات
                والمصروفات، حساب الأقساط المتوقعة وتقييم المخاطر، وإصدار التقارير المالية الرسمية.
            </p>
            <div style="display:flex; gap:12px; flex-wrap:wrap;">
                <a href="<?= $user ? 'dashboard.php' : 'login.php' ?>" class="btn btn-primary">ابدأ العمل الآن</a>
                <a href="register.php" class="btn btn-outline" style="background:rgba(255,255,255,0.1);color:#fff;border-color:rgba(255,255,255,0.25);">تسجيل صاحب مشروع جديد</a>
            </div>
        </div>

        <div class="hero-preview-card">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
                <strong style="color:var(--navy-900);">نموذج استرشادي لتحليل المشروع</strong>
                <span class="badge badge-info">بيانات توضيحية</span>
            </div>
            <div class="preview-row"><span>الإيرادات الشهرية</span><strong>145,000.00 ج.م</strong></div>
            <div class="preview-row"><span>المصروفات التشغيلية</span><strong>92,000.00 ج.م</strong></div>
            <div class="preview-row"><span>صافي الربح التقديري</span><strong class="text-profit">53,000.00 ج.م</strong></div>
            <div class="preview-row"><span>هامش الربح</span><strong>36.55%</strong></div>
            <div class="preview-row" style="border:none;"><span>القسط الشهري التقديري (36 شهرًا)</span><strong>13,190.40 ج.م</strong></div>
            <div class="alert alert-info" style="margin-top:12px;margin-bottom:0;font-size:12px;">
                المؤشرات التقديرية للاسترشاد ولا تمثل قرار تمويل رسميًا قبل مراجعة المحلل وجهة التمويل.
            </div>
        </div>
    </section>

    <section class="services-section" id="services">
        <h2 style="color:var(--navy-900); font-size:26px;">أقسام وقدرات النظام</h2>
        <div class="services-grid">
            <div class="service-card">
                <div style="font-size:28px;">🏢</div>
                <h3>إدارة المشروعات والمصروفات</h3>
                <p>توثيق رأس المال، الإيرادات، التكاليف، عدد العاملين، وسجل المصروفات التفصيلي لكل مشروع.</p>
            </div>
            <div class="service-card">
                <div style="font-size:28px;">📈</div>
                <h3>التحليل المالي ومؤشرات السداد</h3>
                <p>حساب صافي الربح، هامش الربح، نسبة الالتزامات، القسط الشهري المتوقع، وتقييم المخاطر.</p>
            </div>
            <div class="service-card">
                <div style="font-size:28px;">🏦</div>
                <h3>إدارة جهات التمويل والقرارات</h3>
                <p>ربط طلبات التمويل بشروط الجهات المانحة وإصدار القرارات النهائية (قبول، مشروط، رفض).</p>
            </div>
            <div class="service-card">
                <div style="font-size:28px;">📑</div>
                <h3>التقارير والطباعة والتصدير</h3>
                <p>تقارير تفاعلية قابلة للبحث والتصفية والطباعة إلى PDF والتصدير المباشر إلى Excel (CSV).</p>
            </div>
        </div>
    </section>

    <section class="services-section" id="roles" style="padding-top:10px;">
        <h2 style="color:var(--navy-900); font-size:24px;">صلاحيات فعلية متعددة الأدوار (RBAC)</h2>
        <div class="services-grid">
            <div class="service-card">
                <h3>مدير النظام</h3>
                <p>إدارة المستخدمين، جهات التمويل، إسناد الطلبات، مراجعة سجل النشاطات وكافة التقارير.</p>
            </div>
            <div class="service-card">
                <h3>صاحب المشروع</h3>
                <p>إدارة مشروعاته ومصروفاته، تقديم طلبات التمويل، ومتابعة التحليل والقرار المصرح بعرضه.</p>
            </div>
            <div class="service-card">
                <h3>محلل التمويل</h3>
                <p>دراسة الطلبات المسندة إليه، تقييم القدرة على السداد والمخاطر، وحفظ التوصيات المالية.</p>
            </div>
            <div class="service-card">
                <h3>ممثل جهة التمويل</h3>
                <p>متابعة الطلبات التابعة لجهته فقط، مراجعة التحليل المالي، وإصدار القرار الرسمي.</p>
            </div>
        </div>
    </section>

    <section class="services-section" id="contact" style="padding-top:10px;">
        <div class="card" style="max-width:780px;margin:0 auto;">
            <div class="card-header">
                <h2 class="card-title">تواصل معنا</h2>
                <span class="badge badge-info">استفسارات ودعم المنصة</span>
            </div>
            <div class="card-body">
                <div id="contactFeedback"></div>
                <form id="contactForm" class="form-grid">
                    <div class="form-group">
                        <label class="form-label">الاسم الكامل *</label>
                        <input type="text" id="cntName" class="form-control" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label">البريد الإلكتروني *</label>
                        <input type="email" id="cntEmail" class="form-control" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label">رقم الهاتف</label>
                        <input type="text" id="cntPhone" class="form-control">
                    </div>
                    <div class="form-group">
                        <label class="form-label">موضوع الرسالة *</label>
                        <input type="text" id="cntSubject" class="form-control" required>
                    </div>
                    <div class="form-group full">
                        <label class="form-label">نص الرسالة *</label>
                        <textarea id="cntMessage" class="form-control" required></textarea>
                    </div>
                    <div class="form-group full" style="align-items:flex-end;">
                        <button type="submit" class="btn btn-primary">إرسال الرسالة</button>
                    </div>
                </form>
            </div>
        </div>
    </section>

    <footer style="background:var(--navy-950);color:#cbd5e1;text-align:center;padding:24px;font-size:13.5px;">
        <strong>تمويلك — <?= e(APP_NAME) ?></strong> | © <?= date('Y') ?> جميع الحقوق محفوظة
    </footer>

    <script>
        document.getElementById('contactForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fb = document.getElementById('contactFeedback');
            const csrf = document.querySelector('meta[name="csrf-token"]')?.content || '';
            const showMsg = (text, cls) => {
                fb.textContent = '';
                const box = document.createElement('div');
                box.className = 'alert ' + cls;
                box.textContent = text;
                fb.appendChild(box);
            };
            try {
                const res = await fetch('api/contact.php', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Accept': 'application/json',
                        'X-CSRF-TOKEN': csrf,
                    },
                    body: JSON.stringify({
                        name: document.getElementById('cntName').value,
                        email: document.getElementById('cntEmail').value,
                        phone: document.getElementById('cntPhone').value,
                        subject: document.getElementById('cntSubject').value,
                        message: document.getElementById('cntMessage').value,
                    }),
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'تعذر إرسال الرسالة');
                showMsg(data.message, 'alert-success');
                document.getElementById('contactForm').reset();
            } catch (err) {
                showMsg(err.message, 'alert-danger');
            }
        });
    </script>
</body>
</html>
