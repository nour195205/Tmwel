/**
 * خادم التشغيل المحلي (Node.js) على المنفذ 8080
 * يتيح تشغيل النظام بالكامل فورًا عند عدم توفر خادم PHP/MySQL محليًا،
 * مع الحفاظ على نفس واجهات الـ API، الصلاحيات (RBAC)، التشفير، وحماية CSRF.
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const url = require('url');

const PORT = Number(process.env.PORT || 8080);
const ROOT = __dirname;
const STORE_PATH = path.join(ROOT, 'database', 'local_store.json');
const APP_ENV = String(process.env.APP_ENV || 'production').toLowerCase();
const APP_DEMO_MODE = String(process.env.APP_DEMO_MODE || 'false').toLowerCase() === 'true';
const UPLOAD_ROOT = process.env.UPLOAD_DIR ? path.resolve(process.env.UPLOAD_DIR) : path.join(ROOT, 'uploads');
const MAX_BODY_BYTES = 10 * 1024 * 1024;
const SECURITY_HEADERS = {
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
};

function sanitizeCsvCell(val) {
    const str = String(val ?? '');
    return /^[\s]*[=+\-@\t\r]/.test(str) ? "'" + str : str;
}

function escapeJsonForScript(obj) {
    return JSON.stringify(obj)
        .replace(/</g, '\\u003c')
        .replace(/>/g, '\\u003e')
        .replace(/&/g, '\\u0026')
        .replace(/\u2028/g, '\\u2028')
        .replace(/\u2029/g, '\\u2029');
}

function validateStrongPassword(pw) {
    if (typeof pw !== 'string' || pw.length < 8) return 'كلمة المرور يجب أن لا تقل عن 8 أحرف.';
    if (!/[A-Za-z\u0600-\u06FF]/.test(pw) || !/\d/.test(pw)) return 'كلمة المرور يجب أن تحتوي على أحرف وأرقام على الأقل.';
    return null;
}

function validateUploadBuffer(buf, ext) {
    const e = String(ext || '').toLowerCase();
    const map = { pdf: 'application/pdf', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp' };
    if (!map[e] || !Buffer.isBuffer(buf) || buf.length === 0) return null;
    if (e === 'pdf' && buf.subarray(0, 5).toString('ascii') === '%PDF-') return map[e];
    if (e === 'png' && buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return map[e];
    if ((e === 'jpg' || e === 'jpeg') && buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return map[e];
    if (e === 'webp' && buf.length >= 12 && buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') return map[e];
    return null;
}

const rateBuckets = new Map();
function checkRateLimit(bucket, key, maxAttempts, windowMs) {
    const now = Date.now();
    const fullKey = `${bucket}:${key}`;
    const list = (rateBuckets.get(fullKey) || []).filter(t => now - t < windowMs);
    if (list.length >= maxAttempts) {
        rateBuckets.set(fullKey, list);
        return false;
    }
    list.push(now);
    rateBuckets.set(fullKey, list);
    return true;
}

const APP_NAME = 'نظام تحليل تمويل المشروعات الصغيرة وريادة الأعمال';
const APP_SHORT_NAME = 'تمويلك | التحليل المالي';
const APP_VERSION = '1.0.0';
const DEFAULT_ANNUAL_RATE_PERCENT = 12.0;
const ANALYTICAL_DISCLAIMER = 'تنويه: جميع مؤشرات التحليل المالي والأقساط المتوقعة وتقييمات المخاطر هي مؤشرات استرشادية وتقديرية لدعم الدراسة فقط، ولا تُعد قرار تمويل رسميًا أو التزامًا تعاقديًا من جهة التمويل.';

const ROLE_LABELS = {
    admin: 'مدير النظام',
    project_owner: 'صاحب مشروع',
    analyst: 'محلل تمويل',
    entity_rep: 'ممثل جهة تمويل',
};
const PROJECT_STATUSES = {
    active: 'نشط',
    under_study: 'قيد الدراسة',
    funded: 'مموّل',
    archived: 'مؤرشف',
};
const REPAYMENT_STATUSES = {
    pending: 'قيد الانتظار',
    paid: 'تم السداد',
    partial: 'سداد جزئي',
    overdue: 'متأخر عن السداد',
};
const REQUEST_STATUSES = {
    pending: 'جديد / بانتظار المراجعة',
    under_study: 'قيد الدراسة والتحليل',
    analyzed: 'تم التحليل المالي',
    approved: 'مقبول',
    conditional: 'موافقة مشروطة',
    rejected: 'مرفوض',
    cancelled: 'ملغى',
};
const RECOMMENDATION_LABELS = {
    strongly_recommend: 'يوصى بالتمويل بشدة',
    recommend_with_conditions: 'يوصى بالتمويل مع شروط',
    defer: 'تأجيل لحين استكمال المتطلبات',
    reject: 'لا يوصى بالتمويل',
};
const RISK_LABELS = {
    low: 'مخاطر منخفضة',
    medium: 'مخاطر متوسطة',
    high: 'مخاطر مرتفعة',
};
const CAPACITY_LABELS = {
    high: 'قدرة عالية على السداد',
    medium: 'قدرة متوسطة على السداد',
    low: 'قدرة منخفضة على السداد',
};
const DECISION_LABELS = {
    approved: 'موافقة نهائية',
    conditional: 'موافقة مشروطة',
    rejected: 'رفض التمويل',
};
const SECTOR_OPTIONS = [
    'الصناعة والتصنيع',
    'الأغذية والمشروبات',
    'التكنولوجيا واللوجستيات',
    'التجارة الإلكترونية',
    'الخدمات المهنية',
    'الزراعة والإنتاج الحيواني',
    'التجزئة والمبيعات',
    'التعليم والتدريب',
    'الرعاية الصحية',
];
const EXPENSE_TYPES = [
    'مواد خام ومستلزمات',
    'رواتب وأجور',
    'إيجار ومرافق',
    'تسويق وإعلانات',
    'شحن ولوجستيات',
    'صيانة وتشغيل',
    'رسوم وتراخيص',
    'أخرى',
];
const REVENUE_SOURCES = [
    'مبيعات التجزئة والمتاجر',
    'مبيعات الجملة والتعاقدات',
    'خدمات واشتراكات',
    'عمولات المنصة والتوصيل',
    'مبيعات الفروع والكافيهات',
    'تصدير ومبيعات خارجية',
    'أخرى',
];
const KYC_STATUS_LABELS = {
    pending: 'بانتظار المراجعة',
    verified: 'تم التحقق والاعتماد',
    incomplete: 'مستندات غير مكتملة',
    rejected: 'مرفوض',
};
const LEGAL_FORM_OPTIONS = [
    'منشأة فردية',
    'شركة ذات مسؤولية محدودة',
    'شركة تضامن',
    'شركة توصية بسيطة',
    'شركة مساهمة',
    'عمل حر / نشاط متناهي الصغر',
];
const GUARANTEE_TYPES = [
    'كشف حساب بنكي وتدفقات نقدية',
    'ضمان شخصي / كفيل مقتدر',
    'رهن أصول أو معدات المشروع',
    'شيكات أو أوراق تجارية مؤجلة',
    'ودائع أو شهادات ادخار بنكية',
    'تمويل بضمان النشاط التجاري فقط',
];

function maskSensitive(val, tail = 4) {
    const s = String(val || '').trim();
    if (!s) return '—';
    if (s.length <= tail) return '•'.repeat(s.length);
    const prefix = s.length > 10 ? s.slice(0, 4) : '';
    const maskedLen = Math.max(4, s.length - prefix.length - tail);
    return prefix + '•'.repeat(maskedLen) + s.slice(-tail);
}

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(password, salt, 64).toString('hex');
    return `scrypt:${salt}:${derived}`;
}

function verifyPassword(password, stored) {
    if (!stored || !stored.startsWith('scrypt:')) return false;
    const [, salt, hash] = stored.split(':');
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(hash, 'hex');
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
}

function createInitialStore() {
    const demoHash = hashPassword('Tamweel@2026');
    const now = new Date().toISOString().slice(0, 19).replace('T', ' ');
    return {
        financing_entities: [
            { id: 1, name: 'بنك تنمية المشروعات الصغيرة', entity_type: 'بنك تمويل متخصص', contact_person: 'أ. طارق المنصور', email: 'sme@devbank.example', phone: '01001112233', address: 'القاهرة - وسط البلد، شارع قصر النيل', financing_types: 'تمويل رأسمال عامل، تمويل آلات ومعدات، توسع تشغيلي', min_amount: 25000, max_amount: 1500000, annual_rate_percent: 11.5, max_term_months: 60, conditions: 'سجل تجاري ساري، دراسة جدوى أو قوائم مالية لآخر 6 أشهر، ألا تتجاوز نسبة الالتزامات 45%.', status: 'active' },
            { id: 2, name: 'صندوق رواد المستقبل للتمويل', entity_type: 'صندوق تمويل تنموي', contact_person: 'م. سارة العتيبي', email: 'funding@ruwadfund.example', phone: '01122334455', address: 'الجيزة - المهندسين، محور 26 يوليو', financing_types: 'قروض ميسرة، تمويل تأسيسي، تمويل تقني', min_amount: 10000, max_amount: 500000, annual_rate_percent: 8.0, max_term_months: 48, conditions: 'خطة عمل واضحة، هامش ربح تشغيلي موجب أو خطة تعادل خلال 12 شهرًا.', status: 'active' },
            { id: 3, name: 'شركة نماء للتمويل متناهي الصغر', entity_type: 'شركة تمويل مرخصة', contact_person: 'أ. خالد الشريف', email: 'credit@namaafin.example', phone: '01233445566', address: 'الإسكندرية - سموحة، برج الأعمال', financing_types: 'تمويل قصير الأجل، تمويل مخزون، تمويل تشغيلي سريع', min_amount: 5000, max_amount: 250000, annual_rate_percent: 14.0, max_term_months: 36, conditions: 'نشاط قائم منذ 3 أشهر على الأقل، فواتير مصروفات وإيرادات موثقة.', status: 'active' },
        ],
        users: [
            { id: 1, full_name: 'د. أحمد عبد الرحمن', email: 'admin@tamweel.local', phone: '01010000001', password_hash: demoHash, role: 'admin', financing_entity_id: null, job_title: 'مدير النظام والمشرف العام', national_id: '28901011234561', city: 'القاهرة', status: 'active', created_at: now },
            { id: 2, full_name: 'محمد حسن السعيد', email: 'owner1@tamweel.local', phone: '01010000002', password_hash: demoHash, role: 'project_owner', financing_entity_id: null, job_title: 'مؤسس مصنع تعبئة وتغليف', national_id: '29205121234562', city: 'العاشر من رمضان', status: 'active', created_at: now },
            { id: 3, full_name: 'سلمى إبراهيم فؤاد', email: 'owner2@tamweel.local', phone: '01010000003', password_hash: demoHash, role: 'project_owner', financing_entity_id: null, job_title: 'مؤسسة علامة تجارية غذائية', national_id: '29508191234563', city: 'الإسكندرية', status: 'active', created_at: now },
            { id: 4, full_name: 'أ. كريم محمود نصار', email: 'analyst@tamweel.local', phone: '01010000004', password_hash: demoHash, role: 'analyst', financing_entity_id: null, job_title: 'محلل مخاطر وتمويل أول', national_id: '29003151234564', city: 'القاهرة', status: 'active', created_at: now },
            { id: 5, full_name: 'أ. ليلى عبد العزيز', email: 'analyst2@tamweel.local', phone: '01010000005', password_hash: demoHash, role: 'analyst', financing_entity_id: null, job_title: 'محللة مالية للمشروعات الناشئة', national_id: '29311201234565', city: 'الجيزة', status: 'active', created_at: now },
            { id: 6, full_name: 'أ. طارق المنصور', email: 'entity1@tamweel.local', phone: '01010000006', password_hash: demoHash, role: 'entity_rep', financing_entity_id: 1, job_title: 'مدير ائتمان المشروعات الصغيرة', national_id: '28507081234566', city: 'القاهرة', status: 'active', created_at: now },
            { id: 7, full_name: 'م. سارة العتيبي', email: 'entity2@tamweel.local', phone: '01010000007', password_hash: demoHash, role: 'entity_rep', financing_entity_id: 2, job_title: 'ممثلة لجنة التمويل - صندوق رواد', national_id: '29109021234567', city: 'الجيزة', status: 'active', created_at: now },
        ],
        projects: [
            { id: 1, user_id: 2, name: 'مصنع النخبة للتعبئة والتغليف الصديق للبيئة', description: 'إنتاج عبوات كرتونية وورقية قابلة للتحلل لتوريدها للمطاعم والمتاجر الإلكترونية.', sector: 'الصناعة والتصنيع', location: 'العاشر من رمضان - المنطقة الصناعية الثالثة', established_date: '2023-03-15', capital: 350000, revenues: 145000, costs: 92000, net_profit: 53000, employees_count: 14, status: 'under_study' },
            { id: 2, user_id: 2, name: 'منصة توصيل ذكية لقطع الغيار', description: 'تطبيق لوجستي يربط ورش الصيانة بموردي قطع الغيار مع خدمة التوصيل خلال ساعتين.', sector: 'التكنولوجيا واللوجستيات', location: 'القاهرة - مدينة نصر', established_date: '2024-06-01', capital: 180000, revenues: 78000, costs: 54000, net_profit: 24000, employees_count: 8, status: 'active' },
            { id: 3, user_id: 3, name: 'مخبز ومعمل نكهة للمخبوزات الصحية', description: 'تصنيع وتوزيع مخبوزات خالية من الجلوتين ومنخفضة السكر للسوبرماركت والكافيهات.', sector: 'الأغذية والمشروبات', location: 'الإسكندرية - رشدي', established_date: '2022-11-10', capital: 220000, revenues: 112000, costs: 74000, net_profit: 38000, employees_count: 11, status: 'funded' },
            { id: 4, user_id: 3, name: 'متجر حِرفي للتجارة الإلكترونية', description: 'سوق إلكتروني لتسويق المنتجات الحرفية اليدوية وتصديرها للخارج.', sector: 'التجارة الإلكترونية', location: 'الإسكندرية - سموحة', established_date: '2025-01-12', capital: 95000, revenues: 42000, costs: 39500, net_profit: 2500, employees_count: 4, status: 'active' },
        ],
        expenses: [
            { id: 1, project_id: 1, recorded_by: 2, expense_type: 'مواد خام ومستلزمات', amount: 42000, expense_date: '2026-11-05', description: 'شراء لفائف ورق كرافت وأحبار طباعة مائية' },
            { id: 2, project_id: 1, recorded_by: 2, expense_type: 'رواتب وأجور', amount: 31000, expense_date: '2026-11-28', description: 'رواتب 14 عاملًا وفني تشغيل' },
            { id: 3, project_id: 1, recorded_by: 2, expense_type: 'إيجار ومرافق', amount: 14500, expense_date: '2026-11-01', description: 'إيجار الهنجر الصناعي وكهرباء 3 فاز' },
            { id: 4, project_id: 2, recorded_by: 2, expense_type: 'رواتب وأجور', amount: 26000, expense_date: '2026-11-28', description: 'فريق التطوير وخدمة العملاء' },
            { id: 5, project_id: 2, recorded_by: 2, expense_type: 'تسويق وإعلانات', amount: 12000, expense_date: '2026-11-14', description: 'حملات استقطاب الورش عبر المنصات الرقمية' },
            { id: 6, project_id: 3, recorded_by: 3, expense_type: 'مواد خام ومستلزمات', amount: 38000, expense_date: '2026-11-08', description: 'دقيق لوز وشوفان ومكونات صحية مستوردة' },
            { id: 7, project_id: 3, recorded_by: 3, expense_type: 'صيانة وتشغيل', amount: 8500, expense_date: '2026-11-19', description: 'صيانة أفران التخمير والتبريد' },
            { id: 8, project_id: 4, recorded_by: 3, expense_type: 'شحن ولوجستيات', amount: 11500, expense_date: '2026-11-22', description: 'شحن وتغليف طلبات العملاء' },
        ],
        funding_requests: [
            { id: 1, request_code: 'FR-2026-0001', project_id: 1, user_id: 2, financing_entity_id: 1, assigned_analyst_id: 4, requested_amount: 400000, repayment_months: 36, purpose: 'شراء خط قص وطباعة آلي لرفع الطاقة الإنتاجية بنسبة 65% وتلبية عقود توريد جديدة.', request_date: '2026-11-10', status: 'analyzed', notes: 'تم إرفاق عقود التوريد المبدئية.' },
            { id: 2, request_code: 'FR-2026-0002', project_id: 3, user_id: 3, financing_entity_id: 2, assigned_analyst_id: 4, requested_amount: 180000, repayment_months: 24, purpose: 'افتتاح نقطة توزيع ثانية وشراء سيارة تبريد مجهزة.', request_date: '2026-10-20', status: 'approved', notes: 'المشروع يحقق نموًا مستمرًا منذ 3 سنوات.' },
            { id: 3, request_code: 'FR-2026-0003', project_id: 2, user_id: 2, financing_entity_id: 2, assigned_analyst_id: 5, requested_amount: 150000, repayment_months: 24, purpose: 'توسيع التغطية اللوجستية في محافظات الدلتا وتطوير نظام التتبع.', request_date: '2026-11-25', status: 'under_study', notes: 'قيد المراجعة المالية التفصيلية.' },
            { id: 4, request_code: 'FR-2026-0004', project_id: 4, user_id: 3, financing_entity_id: 3, assigned_analyst_id: null, requested_amount: 120000, repayment_months: 18, purpose: 'تمويل مخزون موسمي وحملة تسويقية للتوسع الإقليمي.', request_date: '2026-12-02', status: 'pending', notes: 'بانتظار إسناد محلل التمويل.' },
        ],
        financial_analyses: [
            { id: 1, funding_request_id: 1, analyst_id: 4, total_revenues: 145000, total_expenses: 92000, net_profit: 53000, profit_margin: 36.55, existing_obligations: 6500, debt_to_income_ratio: 13.58, repayment_capacity_score: 84, repayment_capacity_level: 'high', risk_level: 'low', expected_monthly_installment: 13190.40, assumed_annual_rate: 11.5, recommendation: 'strongly_recommend', analyst_notes: 'التدفقات النقدية قوية وهامش الربح مرتفع (36.55%)، القسط المتوقع يمثل أقل من 25% من صافي الربح الشهري مما يمنح أمانًا ممتازًا للسداد.', visible_to_owner: 1, analysis_date: '2026-11-18' },
            { id: 2, funding_request_id: 2, analyst_id: 4, total_revenues: 112000, total_expenses: 74000, net_profit: 38000, profit_margin: 33.93, existing_obligations: 4000, debt_to_income_ratio: 10.84, repayment_capacity_score: 88, repayment_capacity_level: 'high', risk_level: 'low', expected_monthly_installment: 8140.91, assumed_annual_rate: 8.0, recommendation: 'strongly_recommend', analyst_notes: 'سجل تشغيلي مستقر منذ 2022 ونسبة التزامات منخفضة جدًا مقارنة بالإيرادات الشهرية.', visible_to_owner: 1, analysis_date: '2026-10-28' },
            { id: 3, funding_request_id: 3, analyst_id: 5, total_revenues: 78000, total_expenses: 54000, net_profit: 24000, profit_margin: 30.77, existing_obligations: 5000, debt_to_income_ratio: 15.11, repayment_capacity_score: 71, repayment_capacity_level: 'medium', risk_level: 'medium', expected_monthly_installment: 6784.09, assumed_annual_rate: 8.0, recommendation: 'recommend_with_conditions', analyst_notes: 'الأداء المالي جيد ولكن حداثة التأسيس تتطلب تقديم ضمانات أو تقارير ربع سنوية منتظمة.', visible_to_owner: 1, analysis_date: '2026-12-01' },
        ],
        financing_decisions: [
            { id: 1, funding_request_id: 2, entity_rep_id: 7, financing_entity_id: 2, decision: 'approved', approved_amount: 180000, approved_months: 24, annual_rate_percent: 8.0, decision_date: '2026-11-02', decision_notes: 'تمت الموافقة النهائية على كامل مبلغ التمويل بناءً على توصية المحلل المالي وقوة المركز المالي للمشروع.', conditions_text: 'صرف الدفعة الأولى بعد تقديم عرض سعر سيارة التبريد.' },
        ],
        activity_logs: [
            { id: 1, user_id: 1, action: 'تحديث_صلاحيات', entity_type: 'system', entity_id: null, details: 'تهيئة حسابات النظام والأدوار الأساسية', ip_address: '127.0.0.1', created_at: now },
            { id: 2, user_id: 2, action: 'تقديم_طلب_تمويل', entity_type: 'funding_requests', entity_id: 1, details: 'تقديم طلب تمويل رقم FR-2026-0001 بمبلغ 400,000', ip_address: '127.0.0.1', created_at: now },
            { id: 3, user_id: 4, action: 'اعتماد_تحليل_مالي', entity_type: 'financial_analyses', entity_id: 1, details: 'إعداد وحفظ التحليل المالي للطلب FR-2026-0001 بتوصية يوصى بشدة', ip_address: '127.0.0.1', created_at: now },
            { id: 4, user_id: 7, action: 'إصدار_قرار_تمويل', entity_type: 'financing_decisions', entity_id: 1, details: 'الموافقة الرسمية على طلب التمويل FR-2026-0002 بمبلغ 180,000', ip_address: '127.0.0.1', created_at: now },
        ],
        notifications: [
            { id: 1, user_id: 2, title: 'تم إعداد التحليل المالي للطلب FR-2026-0001', message: 'أنهى محلل التمويل دراسة طلبك ويمكنك مراجعة الملخص المصرح به.', link: 'requests.php', is_read: 0, created_at: now },
            { id: 2, user_id: 4, title: 'طلب تمويل جديد بانتظار الإسناد', message: 'تم تقديم طلب التمويل FR-2026-0004 لمتجر حِرفي للتجارة الإلكترونية.', link: 'requests.php', is_read: 0, created_at: now },
            { id: 3, user_id: 3, title: 'قرار تمويل رسمي للطلب FR-2026-0002', message: 'تمت الموافقة النهائية على طلب التمويل الخاص بمخبز ومعمل نكهة.', link: 'decisions.php', is_read: 0, created_at: now },
        ],
        request_attachments: [],
        revenues: [
            { id: 1, project_id: 1, recorded_by: 2, revenue_source: 'مبيعات الجملة والتعاقدات', amount: 98000, revenue_date: '2026-11-15', description: 'توريد عبوات كرتونية لسلسلة مطاعم' },
            { id: 2, project_id: 1, recorded_by: 2, revenue_source: 'مبيعات التجزئة والمتاجر', amount: 47000, revenue_date: '2026-11-29', description: 'توريدات متاجر التجزئة' },
            { id: 3, project_id: 2, recorded_by: 2, revenue_source: 'عمولات المنصة والتوصيل', amount: 78000, revenue_date: '2026-11-30', description: 'إجمالي إيرادات اشتراكات وتوصيل الورش' },
            { id: 4, project_id: 3, recorded_by: 3, revenue_source: 'مبيعات الفروع والكافيهات', amount: 112000, revenue_date: '2026-11-28', description: 'إيرادات شهر نوفمبر للمخبوزات الصحية' },
        ],
        contact_messages: [
            { id: 1, name: 'م. ياسر كمال', email: 'yasser@startup.example', phone: '01099887766', subject: 'استفسار عن الانضمام كجهة تمويل', message: 'نرغب في معرفة آلية إدراج صندوقنا ضمن جهات التمويل المتاحة على المنصة.', is_read: 0, created_at: now },
        ],
        password_resets: [],
        customer_kyc: [
            { id: 1, user_id: 2, national_id_expiry: '2030-05-12', full_address: 'العاشر من رمضان - المجاورة 12، فيلا 44', bank_name: 'بنك مصر', bank_account_holder: 'محمد حسن السعيد', iban: 'EG380002000156789012345678901', account_number: '15600012345678', id_front_file: null, id_back_file: null, legal_consent: 1, consent_at: '2026-11-08 10:15:00', consent_ip: '127.0.0.1', verification_status: 'verified', reviewer_notes: 'تمت مطابقة بيانات الهوية والحساب البنكي بنجاح.', reviewed_by: 1 },
            { id: 2, user_id: 3, national_id_expiry: '2031-08-19', full_address: 'الإسكندرية - رشدي، 18 شارع سوريا', bank_name: 'البنك الأهلي المصري', bank_account_holder: 'سلمى إبراهيم فؤاد', iban: 'EG890003000211223344556677889', account_number: '21100088997766', id_front_file: null, id_back_file: null, legal_consent: 1, consent_at: '2026-10-18 11:30:00', consent_ip: '127.0.0.1', verification_status: 'verified', reviewer_notes: 'ملف العميل مكتمل ومعتمد.', reviewed_by: 1 },
        ],
        project_legal_docs: [
            { id: 1, project_id: 1, legal_form: 'شركة ذات مسؤولية محدودة', commercial_register_no: 'CR-104582-SHR', commercial_register_expiry: '2029-03-14', tax_card_no: '452-881-903', license_no: 'IND-2023-8841', premise_type: 'leased', guarantee_type: 'كشف حساب بنكي وتدفقات نقدية', guarantee_details: 'كشف حساب بنكي لآخر 6 أشهر + رهن آلي لخط الإنتاج الجديد', cr_document_file: 'demo_cr_1.pdf', tax_document_file: 'demo_tax_1.pdf', tax_return_file: 'demo_tax_return_1.pdf', monthly_income_proof_file: 'demo_income_1.pdf', capital_proof_file: 'demo_capital_1.pdf', license_document_file: null, guarantee_document_file: null, verification_status: 'verified', reviewer_notes: 'السجل التجاري والبطاقة الضريبية وإثبات الدخل الشهري ورأس المال معتمدة.', reviewed_by: 4 },
            { id: 2, project_id: 3, legal_form: 'منشأة فردية', commercial_register_no: 'CR-88210-ALX', commercial_register_expiry: '2028-11-09', tax_card_no: '319-440-712', license_no: 'FNB-2022-3310', premise_type: 'leased', guarantee_type: 'رهن أصول أو معدات المشروع', guarantee_details: 'تأمين على سيارة التبريد ومعدات المخبز + كشف حساب بنكي', cr_document_file: 'demo_cr_3.pdf', tax_document_file: 'demo_tax_3.pdf', tax_return_file: 'demo_tax_return_3.pdf', monthly_income_proof_file: 'demo_income_3.pdf', capital_proof_file: 'demo_capital_3.pdf', license_document_file: null, guarantee_document_file: null, verification_status: 'verified', reviewer_notes: 'تراخيص النشاط ومستندات الدخل ورأس المال مكتملة.', reviewed_by: 4 },
        ],
        loan_repayments: [
            { id: 1, funding_request_id: 2, installment_number: 1, due_date: '2026-12-02', due_amount: 8140.91, paid_amount: 8140.91, paid_date: '2026-12-01', payment_method: 'تحويل بنكي', reference_no: 'TRF-20261201-881', status: 'paid', notes: 'سداد القسط الأول في الموعد المحدد.', recorded_by: 7 },
            { id: 2, funding_request_id: 2, installment_number: 2, due_date: '2027-01-02', due_amount: 8140.91, paid_amount: 0, paid_date: null, payment_method: null, reference_no: null, status: 'pending', notes: 'القسط الثاني المستحق.', recorded_by: 7 },
            { id: 3, funding_request_id: 2, installment_number: 3, due_date: '2027-02-02', due_amount: 8140.91, paid_amount: 0, paid_date: null, payment_method: null, reference_no: null, status: 'pending', notes: 'القسط الثالث المستحق.', recorded_by: 7 },
        ],
        request_comments: [
            { id: 1, funding_request_id: 1, user_id: 4, message: 'تمت مراجعة كشف الحساب البنكي والسجل الضريبي، البيانات متطابقة مع التدفقات النقدية المسجلة.', is_internal: 0, created_at: '2026-11-26 10:15:00' },
            { id: 2, funding_request_id: 1, user_id: 2, message: 'شكرًا جزيلاً، نأمل استكمال إجراءات المراجعة من جهة التمويل في أقرب وقت.', is_internal: 0, created_at: '2026-11-26 11:30:00' },
            { id: 3, funding_request_id: 1, user_id: 4, message: 'ملاحظة داخلية: يوصى بطلب رهن آلي على خط الإنتاج الجديد ضمن شروط التعاقد.', is_internal: 1, created_at: '2026-11-26 12:00:00' },
        ],
    };
}

function loadStore() {
    if (!fs.existsSync(STORE_PATH)) {
        const init = createInitialStore();
        fs.writeFileSync(STORE_PATH, JSON.stringify(init, null, 2), 'utf8');
        return init;
    }
    const data = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
    const init = createInitialStore();
    if (!Array.isArray(data.notifications)) data.notifications = init.notifications;
    if (!Array.isArray(data.request_attachments)) data.request_attachments = [];
    if (!Array.isArray(data.revenues)) data.revenues = init.revenues;
    if (!Array.isArray(data.contact_messages)) data.contact_messages = init.contact_messages;
    if (!Array.isArray(data.password_resets)) data.password_resets = [];
    if (!Array.isArray(data.customer_kyc)) data.customer_kyc = init.customer_kyc;
    if (!Array.isArray(data.project_legal_docs)) data.project_legal_docs = init.project_legal_docs;
    if (!Array.isArray(data.loan_repayments)) data.loan_repayments = init.loan_repayments;
    if (!Array.isArray(data.request_comments)) data.request_comments = init.request_comments;
    return data;
}

function saveStore(store) {
    fs.writeFileSync(STORE_PATH, JSON.stringify(store, null, 2), 'utf8');
}

function nextId(arr) {
    return arr.reduce((m, x) => Math.max(m, Number(x.id || 0)), 0) + 1;
}

function logActivity(store, userId, action, entityType, entityId, details, ip = '127.0.0.1') {
    store.activity_logs.push({
        id: nextId(store.activity_logs),
        user_id: userId,
        action,
        entity_type: entityType,
        entity_id: entityId,
        details,
        ip_address: ip,
        created_at: new Date().toISOString().slice(0, 19).replace('T', ' '),
    });
}

function addNotification(store, userId, title, message, link = null) {
    if (!userId) return;
    store.notifications.push({
        id: nextId(store.notifications),
        user_id: Number(userId),
        title,
        message,
        link,
        is_read: 0,
        created_at: new Date().toISOString().slice(0, 19).replace('T', ' '),
    });
}

function notifyRole(store, role, title, message, link = null, entityId = null) {
    store.users
        .filter(u => u.role === role && u.status === 'active' && (entityId === null || u.financing_entity_id === entityId))
        .forEach(u => addNotification(store, u.id, title, message, link));
}

function esc(str) {
    return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

function formatMoney(v) {
    return Number(v || 0).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' ج.م';
}

function addMonthsYmd(baseDateStr, monthsToAdd) {
    const base = new Date((baseDateStr || new Date().toISOString().slice(0, 10)) + 'T00:00:00Z');
    base.setUTCMonth(base.getUTCMonth() + monthsToAdd);
    return base.toISOString().slice(0, 10);
}

function generateRepaymentInstallments(store, reqObj, dec, recordedBy) {
    const months = Math.min(360, Math.max(1, Number(dec.approved_months || 0)));
    const principal = Number(dec.approved_amount || 0);
    if (principal <= 0 || months <= 0) return 0;
    const rate = Math.max(0, Math.min(100, Number(dec.annual_rate_percent || 0)));
    const metrics = calculateFinancialMetrics(1, 0, principal, months, rate, 0);
    const monthly = metrics.expected_monthly_installment;
    let added = 0;
    for (let m = 1; m <= months; m++) {
        if (store.loan_repayments.some(lr => lr.funding_request_id === reqObj.id && lr.installment_number === m)) continue;
        store.loan_repayments.push({
            id: nextId(store.loan_repayments),
            funding_request_id: reqObj.id,
            installment_number: m,
            due_date: addMonthsYmd(dec.decision_date, m),
            due_amount: monthly,
            paid_amount: 0,
            paid_date: null,
            payment_method: null,
            reference_no: null,
            status: 'pending',
            notes: null,
            recorded_by: recordedBy,
        });
        added++;
    }
    return added;
}

function calculateFinancialMetrics(totalRevenues, totalExpenses, requestedAmount, repaymentMonths, annualRatePercent, existingObligations = 0) {
    const netProfit = Math.round((totalRevenues - totalExpenses) * 100) / 100;
    const profitMargin = totalRevenues > 0 ? Math.round((netProfit / totalRevenues) * 10000) / 100 : 0;
    const months = Math.max(1, Number(repaymentMonths));
    let expectedInstallment = 0;
    if (annualRatePercent > 0) {
        const r = annualRatePercent / 1200;
        const factor = Math.pow(1 + r, months);
        expectedInstallment = factor > 1
            ? Math.round(requestedAmount * ((r * factor) / (factor - 1)) * 100) / 100
            : Math.round((requestedAmount / months) * 100) / 100;
    } else {
        expectedInstallment = Math.round((requestedAmount / months) * 100) / 100;
    }
    const totalDebt = expectedInstallment + Math.max(0, existingObligations);
    const dti = totalRevenues > 0 ? Math.round((totalDebt / totalRevenues) * 10000) / 100 : 100;
    const coverage = expectedInstallment > 0 ? netProfit / expectedInstallment : 0;

    let score = 50;
    if (netProfit <= 0) score -= 30;
    else if (profitMargin >= 25) score += 20;
    else if (profitMargin >= 12) score += 10;

    if (coverage >= 2.5) score += 25;
    else if (coverage >= 1.5) score += 15;
    else if (coverage >= 1.0) score += 5;
    else score -= 20;

    if (dti <= 25) score += 10;
    else if (dti <= 40) score += 0;
    else if (dti <= 55) score -= 10;
    else score -= 20;

    score = Math.max(5, Math.min(98, Math.round(score)));
    let capacityLevel = 'low', riskLevel = 'high', recommendation = 'reject';
    if (score >= 75) { capacityLevel = 'high'; riskLevel = 'low'; recommendation = 'strongly_recommend'; }
    else if (score >= 55) { capacityLevel = 'medium'; riskLevel = 'medium'; recommendation = 'recommend_with_conditions'; }
    else if (score >= 38) { capacityLevel = 'low'; riskLevel = 'medium'; recommendation = 'defer'; }

    return {
        total_revenues: Math.round(totalRevenues * 100) / 100,
        total_expenses: Math.round(totalExpenses * 100) / 100,
        net_profit: netProfit,
        profit_margin: profitMargin,
        existing_obligations: Math.round(existingObligations * 100) / 100,
        expected_monthly_installment: expectedInstallment,
        assumed_annual_rate: Math.round(annualRatePercent * 100) / 100,
        debt_to_income_ratio: dti,
        installment_coverage_ratio: Math.round(coverage * 100) / 100,
        repayment_capacity_score: score,
        repayment_capacity_level: capacityLevel,
        risk_level: riskLevel,
        suggested_recommendation: recommendation,
    };
}

// إدارة الجلسات في الذاكرة
const sessions = new Map();

function parseCookies(req) {
    const raw = req.headers.cookie || '';
    const out = {};
    raw.split(';').forEach(p => {
        const idx = p.indexOf('=');
        if (idx > 0) out[p.slice(0, idx).trim()] = decodeURIComponent(p.slice(idx + 1).trim());
    });
    return out;
}

function getSession(req, res) {
    const cookies = parseCookies(req);
    let sid = cookies.TAMWEEL_SESSID;
    if (!sid || !sessions.has(sid)) {
        sid = crypto.randomBytes(24).toString('hex');
        sessions.set(sid, { userId: null, csrf: crypto.randomBytes(24).toString('hex') });
        const secureAttr = (req.headers['x-forwarded-proto'] === 'https') ? '; Secure' : '';
        res.setHeader('Set-Cookie', `TAMWEEL_SESSID=${sid}; HttpOnly; SameSite=Lax; Path=/${secureAttr}`);
    }
    return { sid, data: sessions.get(sid) };
}

function rotateSession(req, res, session, userId) {
    sessions.delete(session.sid);
    const newSid = crypto.randomBytes(24).toString('hex');
    const newData = { userId, csrf: crypto.randomBytes(24).toString('hex') };
    sessions.set(newSid, newData);
    const secureAttr = (req.headers['x-forwarded-proto'] === 'https') ? '; Secure' : '';
    res.setHeader('Set-Cookie', `TAMWEEL_SESSID=${newSid}; HttpOnly; SameSite=Lax; Path=/${secureAttr}`);
    session.sid = newSid;
    session.data = newData;
}

function canAccessKycUser(store, targetUserId, user) {
    if (user.role === 'admin') return true;
    if (user.role === 'project_owner') return targetUserId === user.id;
    if (user.role === 'analyst') {
        return store.funding_requests.some(fr => fr.user_id === targetUserId && (fr.assigned_analyst_id === user.id || fr.assigned_analyst_id === null));
    }
    if (user.role === 'entity_rep') {
        return store.funding_requests.some(fr => fr.user_id === targetUserId && fr.financing_entity_id === user.financing_entity_id);
    }
    return false;
}

function getCurrentUser(store, session) {
    if (!session.data.userId) return null;
    const u = store.users.find(x => x.id === session.data.userId && x.status === 'active');
    if (!u) { session.data.userId = null; return null; }
    const ent = u.financing_entity_id ? store.financing_entities.find(e => e.id === u.financing_entity_id) : null;
    return {
        id: u.id,
        full_name: u.full_name,
        email: u.email,
        phone: u.phone,
        role: u.role,
        financing_entity_id: u.financing_entity_id,
        financing_entity_name: ent ? ent.name : null,
        job_title: u.job_title,
        city: u.city,
        status: u.status,
    };
}

function sendJson(res, data, status = 200) {
    res.writeHead(status, {
        ...SECURITY_HEADERS,
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
    });
    res.end(JSON.stringify(data));
}

function sendHtml(res, html, status = 200) {
    res.writeHead(status, {
        ...SECURITY_HEADERS,
        'Content-Type': 'text/html; charset=utf-8',
    });
    res.end(html);
}

function redirect(res, location) {
    res.writeHead(302, { ...SECURITY_HEADERS, Location: location });
    res.end();
}

function readBody(req) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        let exceeded = false;
        req.on('data', c => {
            total += c.length;
            if (total > MAX_BODY_BYTES) {
                exceeded = true;
                req.destroy();
                return reject(new Error('PAYLOAD_TOO_LARGE'));
            }
            chunks.push(c);
        });
        req.on('end', () => {
            if (!exceeded) resolve(Buffer.concat(chunks).toString('utf8'));
        });
        req.on('error', () => {
            if (!exceeded) resolve('');
        });
    });
}

function parseBodyParams(req, raw) {
    const ct = (req.headers['content-type'] || '').toLowerCase();
    if (ct.includes('application/json')) {
        try { return JSON.parse(raw || '{}'); } catch { return {}; }
    }
    const params = new URLSearchParams(raw || '');
    const obj = {};
    for (const [k, v] of params.entries()) obj[k] = v;
    return obj;
}

function canAccessProject(store, projectId, user) {
    if (user.role === 'admin') return true;
    const p = store.projects.find(x => x.id === projectId);
    if (!p) return false;
    if (user.role === 'project_owner') return p.user_id === user.id;
    if (user.role === 'analyst') {
        return store.funding_requests.some(fr => fr.project_id === projectId && (fr.assigned_analyst_id === user.id || fr.assigned_analyst_id === null));
    }
    if (user.role === 'entity_rep') {
        return store.funding_requests.some(fr => fr.project_id === projectId && fr.financing_entity_id === user.financing_entity_id);
    }
    return false;
}

function getAuthorizedRequests(store, user) {
    return store.funding_requests.filter(fr => {
        if (user.role === 'admin') return true;
        if (user.role === 'project_owner') return fr.user_id === user.id;
        if (user.role === 'analyst') return fr.assigned_analyst_id === user.id || fr.assigned_analyst_id === null;
        if (user.role === 'entity_rep') return fr.financing_entity_id === user.financing_entity_id;
        return false;
    });
}

function enrichRequest(store, fr) {
    const p = store.projects.find(x => x.id === fr.project_id) || {};
    const fe = store.financing_entities.find(x => x.id === fr.financing_entity_id) || {};
    const owner = store.users.find(x => x.id === fr.user_id) || {};
    const analyst = fr.assigned_analyst_id ? store.users.find(x => x.id === fr.assigned_analyst_id) : null;
    const hasAnalysis = store.financial_analyses.some(a => a.funding_request_id === fr.id) ? 1 : 0;
    const hasDecision = store.financing_decisions.some(d => d.funding_request_id === fr.id) ? 1 : 0;
    return {
        ...fr,
        project_name: p.name || '',
        project_sector: p.sector || '',
        project_revenues: p.revenues || 0,
        project_costs: p.costs || 0,
        project_capital: p.capital || 0,
        entity_name: fe.name || '',
        entity_rate: fe.annual_rate_percent || DEFAULT_ANNUAL_RATE_PERCENT,
        entity_min_amount: fe.min_amount || 0,
        entity_max_amount: fe.max_amount || 0,
        entity_max_term: fe.max_term_months || 60,
        owner_name: owner.full_name || '',
        analyst_name: analyst ? analyst.full_name : null,
        has_analysis: hasAnalysis,
        has_decision: hasDecision,
    };
}

function renderLayoutShell(pageTitle, activePage, user, csrf, bodyHtml, extraScripts = []) {
    const roleLabel = ROLE_LABELS[user.role] || user.role;
    const navItems = [
        { id: 'dashboard', href: 'dashboard.php', label: 'لوحة التحكم', icon: '📊', roles: ['admin', 'project_owner', 'analyst', 'entity_rep'] },
        { id: 'owners', href: 'owners.php', label: 'أصحاب المشروعات', icon: '👥', roles: ['admin', 'analyst'] },
        { id: 'kyc', href: 'kyc.php', label: 'الملف القانوني والبنكي', icon: '🪪', roles: ['admin', 'project_owner', 'analyst', 'entity_rep'] },
        { id: 'projects', href: 'projects.php', label: 'المشروعات', icon: '🏢', roles: ['admin', 'project_owner', 'analyst', 'entity_rep'] },
        { id: 'revenues', href: 'revenues.php', label: 'الإيرادات', icon: '💵', roles: ['admin', 'project_owner', 'analyst'] },
        { id: 'expenses', href: 'expenses.php', label: 'المصروفات', icon: '🧾', roles: ['admin', 'project_owner', 'analyst'] },
        { id: 'requests', href: 'requests.php', label: 'طلبات التمويل', icon: '💼', roles: ['admin', 'project_owner', 'analyst', 'entity_rep'] },
        { id: 'analysis', href: 'analysis.php', label: 'التحليل المالي', icon: '📈', roles: ['admin', 'project_owner', 'analyst', 'entity_rep'] },
        { id: 'decisions', href: 'decisions.php', label: 'قرارات التمويل', icon: '⚖️', roles: ['admin', 'project_owner', 'analyst', 'entity_rep'] },
        { id: 'repayments', href: 'repayments.php', label: 'متابعة سداد الأقساط', icon: '💳', roles: ['admin', 'project_owner', 'analyst', 'entity_rep'] },
        { id: 'entities', href: 'entities.php', label: 'جهات التمويل', icon: '🏦', roles: ['admin', 'project_owner', 'analyst', 'entity_rep'] },
        { id: 'reports', href: 'reports.php', label: 'التقارير والتصدير', icon: '📑', roles: ['admin', 'project_owner', 'analyst', 'entity_rep'] },
        { id: 'profile', href: 'profile.php', label: 'الملف الشخصي', icon: '👤', roles: ['admin', 'project_owner', 'analyst', 'entity_rep'] },
        { id: 'users', href: 'users.php', label: 'المستخدمون والصلاحيات', icon: '🔐', roles: ['admin'] },
    ];
    const navHtml = navItems
        .filter(i => i.roles.includes(user.role))
        .map(i => `<a href="${i.href}" class="nav-link ${activePage === i.id ? 'active' : ''}"><span class="nav-icon">${i.icon}</span><span>${esc(i.label)}</span></a>`)
        .join('');

    const appUserJson = escapeJsonForScript({
        id: user.id,
        full_name: user.full_name,
        role: user.role,
        financing_entity_id: user.financing_entity_id,
        financing_entity_name: user.financing_entity_name,
    });
    const today = new Date().toISOString().slice(0, 10);

    return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="${esc(csrf)}">
    <title>${esc(pageTitle)} | ${esc(APP_SHORT_NAME)}</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
    <script>
        window.APP_USER = ${appUserJson};
        window.CSRF_TOKEN = ${escapeJsonForScript(csrf)};
    </script>
</head>
<body class="app-body">
    <div id="toast-container" class="toast-container" aria-live="polite"></div>
    <div class="app-shell">
        <aside id="sidebar" class="sidebar">
            <div class="sidebar-brand">
                <a href="dashboard.php" class="brand-logo">
                    <span class="brand-mark">ت</span>
                    <div><strong>تمويلك</strong><small>تحليل تمويل المشروعات</small></div>
                </a>
                <button type="button" id="closeSidebarBtn" class="icon-btn mobile-only" aria-label="إغلاق القائمة">✕</button>
            </div>
            <div class="sidebar-user-box">
                <div class="user-avatar">${esc(user.full_name.slice(0, 1))}</div>
                <div class="user-meta">
                    <strong>${esc(user.full_name)}</strong>
                    <span class="role-pill role-${esc(user.role)}">${esc(roleLabel)}</span>
                    ${user.financing_entity_name ? `<small class="entity-sub">${esc(user.financing_entity_name)}</small>` : ''}
                </div>
            </div>
            <nav class="sidebar-nav" aria-label="القائمة الرئيسية">${navHtml}</nav>
            <div class="sidebar-footer">
                <a href="index.php" class="nav-link subtle"><span class="nav-icon">🌐</span><span>الصفحة التعريفية</span></a>
                <form method="post" action="logout.php" style="margin:0;"><input type="hidden" name="csrf_token" value="${esc(csrf)}"><button type="submit" class="nav-link danger-link" style="width:100%;background:none;border:none;cursor:pointer;text-align:right;font:inherit;"><span class="nav-icon">🚪</span><span>تسجيل الخروج</span></button></form>
            </div>
        </aside>
        <div id="sidebarOverlay" class="sidebar-overlay"></div>
        <div class="main-wrapper">
            <header class="topbar">
                <div class="topbar-right">
                    <button type="button" id="openSidebarBtn" class="icon-btn mobile-only" aria-label="فتح القائمة">☰</button>
                    <div>
                        <h1 class="page-heading">${esc(pageTitle)}</h1>
                        <p class="page-subheading">${esc(APP_NAME)}</p>
                    </div>
                </div>
                <div class="topbar-actions">
                    <span class="date-chip">📅 ${today}</span>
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
                    <form method="post" action="logout.php" style="display:inline;margin:0;"><input type="hidden" name="csrf_token" value="${esc(csrf)}"><button type="submit" class="btn btn-sm btn-danger-outline">خروج</button></form>
                </div>
            </header>
            <main class="main-content">${bodyHtml}</main>
            <footer class="app-footer">
                <span>© ${new Date().getFullYear()} ${esc(APP_NAME)} — جميع المؤشرات الحسابية استرشادية لدعم القرار</span>
                <span>الإصدار ${esc(APP_VERSION)}</span>
            </footer>
        </div>
    </div>
    <script src="assets/js/app.js"></script>
    ${extraScripts.map(s => (typeof s === 'object' && s.src)
        ? `<script src="${esc(s.src)}"${s.integrity ? ` integrity="${esc(s.integrity)}" crossorigin="anonymous"` : ''}></script>`
        : `<script src="${esc(s)}"></script>`).join('')}
</body>
</html>`;
}

/**
 * قراءة ملف الصفحة الفعلي .php وتحويل مقاطع العرض البسيطة لتعمل متطابقة مع PHP
 */
function renderPhpPage(filename, user, csrf) {
    let raw = fs.readFileSync(path.join(ROOT, filename), 'utf8');
    let pageTitle = APP_SHORT_NAME;
    let activePage = filename.replace('.php', '');
    let extraScripts = [];

    const startMatch = raw.match(/render_layout_start\(\s*'([^']+)'\s*,\s*'([^']+)'/);
    if (startMatch) {
        pageTitle = startMatch[1];
        activePage = startMatch[2];
    }
    const endMatch = raw.match(/render_layout_end\(\s*\[([\s\S]*)\]\s*\)/);
    if (endMatch) {
        const block = endMatch[1];
        const objMatches = [...block.matchAll(/\[\s*'src'\s*=>\s*'([^']+)'\s*,\s*'integrity'\s*=>\s*'([^']+)'\s*,?\s*\]/g)];
        let rest = block;
        for (const m of objMatches) {
            extraScripts.push({ src: m[1], integrity: m[2] });
            rest = rest.replace(m[0], '');
        }
        for (const m of rest.matchAll(/'([^']+)'/g)) {
            extraScripts.push(m[1]);
        }
    }

    // استخراج المحتوى بين render_layout_start و render_layout_end
    const firstClose = raw.indexOf('?>');
    const lastOpen = raw.lastIndexOf('<?php');
    let body = raw.slice(firstClose + 2, lastOpen).trim();

    const evalCond = (cond) => {
        const c = cond.trim();
        if (c === '$canWrite') return ['admin', 'project_owner'].includes(user.role);
        if (c === '$canCreate') return ['admin', 'project_owner'].includes(user.role);
        if (c === '$isAdmin') return user.role === 'admin';
        if (c === '$canAnalyze') return ['admin', 'analyst'].includes(user.role);
        if (c === '$canDecide') return ['admin', 'entity_rep'].includes(user.role);
        if (c === '$canCollect') return ['admin', 'entity_rep'].includes(user.role);
        if (c === '$canSubmitKyc') return ['admin', 'project_owner'].includes(user.role);
        if (c === '$canReviewKyc') return ['admin', 'analyst'].includes(user.role);
        if (c === "$user['role'] === 'admin'") return user.role === 'admin';
        if (c === "in_array($user['role'], ['admin', 'project_owner'], true)") return ['admin', 'project_owner'].includes(user.role);
        if (c === "in_array($user['role'], ['admin', 'analyst'], true)") return ['admin', 'analyst'].includes(user.role);
        return false;
    };

    // معالجة كتل if المتداخلة من الداخل للخارج
    let prev;
    do {
        prev = body;
        body = body.replace(/<\?php\s+if\s*\(([\s\S]*?)\)\s*:\s*\?>((?:(?!<\?php\s+if\b)[\s\S])*?)<\?php\s+endif;\s*\?>/g,
            (_, cond, inner) => (evalCond(cond) ? inner : '')
        );
    } while (body !== prev);

    // معالجة حلقات foreach المعروفة
    const listMap = {
        'get_sector_options()': SECTOR_OPTIONS,
        'get_expense_types()': EXPENSE_TYPES,
        'get_revenue_sources()': REVENUE_SOURCES,
        'get_kyc_status_labels()': KYC_STATUS_LABELS,
        'get_legal_form_options()': LEGAL_FORM_OPTIONS,
        'get_guarantee_types()': GUARANTEE_TYPES,
        'get_project_statuses()': PROJECT_STATUSES,
        'get_repayment_statuses()': REPAYMENT_STATUSES,
        'get_request_statuses()': REQUEST_STATUSES,
        'get_risk_labels()': RISK_LABELS,
        'get_capacity_labels()': CAPACITY_LABELS,
        'get_recommendation_labels()': RECOMMENDATION_LABELS,
        'get_decision_labels()': DECISION_LABELS,
        'get_role_labels()': ROLE_LABELS,
    };

    body = body.replace(/<\?php\s+foreach\s*\((.*?)\s+as\s+(?:\$(\w+)\s*=>\s*)?\$(\w+)\)\s*:\s*\?>([\s\S]*?)<\?php\s+endforeach;\s*\?>/g,
        (_, sourceExpr, keyVar, valVar, inner) => {
            const src = listMap[sourceExpr.trim()];
            if (!src) return '';
            if (Array.isArray(src)) {
                return src.map(item => inner.replace(new RegExp(`<\\?=\\s*e\\(\\$${valVar}\\)\\s*\\?>`, 'g'), esc(item))).join('');
            }
            return Object.entries(src).map(([k, v]) =>
                inner
                    .replace(new RegExp(`<\\?=\\s*e\\(\\$${keyVar}\\)\\s*\\?>`, 'g'), esc(k))
                    .replace(new RegExp(`<\\?=\\s*e\\(\\$${valVar}\\)\\s*\\?>`, 'g'), esc(v))
            ).join('');
        }
    );

    // معالجة التعبيرات المضمنة <?= ... ?>
    body = body
        .replace(/<\?=\s*e\(ANALYTICAL_DISCLAIMER\)\s*\?>/g, esc(ANALYTICAL_DISCLAIMER))
        .replace(/<\?=\s*DEFAULT_ANNUAL_RATE_PERCENT\s*\?>/g, String(DEFAULT_ANNUAL_RATE_PERCENT))
        .replace(/<\?=\s*date\('Y-m-d'\)\s*\?>/g, new Date().toISOString().slice(0, 10))
        .replace(/<\?=\s*json_encode\(\$canWrite\)\s*\?>/g, JSON.stringify(['admin', 'project_owner'].includes(user.role)))
        .replace(/<\?=\s*json_encode\(\$canAnalyze\)\s*\?>/g, JSON.stringify(['admin', 'analyst'].includes(user.role)))
        .replace(/<\?=\s*json_encode\(\$canDecide\)\s*\?>/g, JSON.stringify(['admin', 'entity_rep'].includes(user.role)))
        .replace(/<\?=\s*json_encode\(\$canCollect\)\s*\?>/g, JSON.stringify(['admin', 'entity_rep'].includes(user.role)))
        .replace(/<\?=\s*json_encode\(\$isAdmin\)\s*\?>/g, JSON.stringify(user.role === 'admin'))
        .replace(/<\?=\s*json_encode\(\$canSubmitKyc\)\s*\?>/g, JSON.stringify(['admin', 'project_owner'].includes(user.role)))
        .replace(/<\?=\s*json_encode\(\$canReviewKyc\)\s*\?>/g, JSON.stringify(['admin', 'analyst'].includes(user.role)))
        .replace(/<\?=\s*json_encode\(\$user\['role'\] === 'admin'\)\s*\?>/g, JSON.stringify(user.role === 'admin'))
        .replace(/<\?=\s*json_encode\(get_role_labels\(\),\s*JSON_UNESCAPED_UNICODE\)\s*\?>/g, JSON.stringify(ROLE_LABELS));

    return renderLayoutShell(pageTitle, activePage, user, csrf, body, extraScripts);
}

function renderIndexPage(user, csrf = '') {
    return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="${esc(csrf)}">
    <title>${esc(APP_NAME)}</title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
    <style>
        .landing-nav { background: var(--white); border-bottom: 1px solid var(--border); padding: 16px 7%; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 14px; }
        .landing-links { display: flex; gap: 22px; font-weight: 700; color: var(--text-secondary); }
        .landing-hero { background: linear-gradient(135deg, var(--navy-950) 0%, var(--navy-800) 100%); color: var(--white); padding: 68px 7%; display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 40px; align-items: center; }
        .hero-badge { display: inline-block; background: rgba(29, 111, 232, 0.25); color: #93c5fd; padding: 6px 14px; border-radius: 999px; font-size: 13px; font-weight: 700; margin-bottom: 16px; }
        .landing-hero h1 { font-size: 38px; line-height: 1.45; margin-bottom: 16px; }
        .landing-hero h1 span { color: #60a5fa; }
        .landing-hero p { color: #cbd5e1; font-size: 16px; margin-bottom: 26px; }
        .hero-preview-card { background: var(--white); color: var(--text-main); border-radius: 18px; padding: 24px; box-shadow: 0 24px 50px rgba(0, 0, 0, 0.35); }
        .preview-row { display: flex; justify-content: space-between; padding: 10px 0; border-bottom: 1px solid var(--border); font-size: 14px; }
        .services-section { padding: 60px 7%; background: var(--bg-page); }
        .services-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 18px; margin-top: 26px; }
        .service-card { background: var(--white); border: 1px solid var(--border); border-radius: 16px; padding: 22px; box-shadow: var(--shadow-sm); }
        .service-card h3 { color: var(--navy-900); margin: 10px 0 8px; font-size: 17px; }
        .service-card p { color: var(--text-secondary); font-size: 13.5px; }
        @media (max-width: 900px) { .landing-hero { grid-template-columns: 1fr; } }
    </style>
</head>
<body>
    <header class="landing-nav">
        <a href="index.php" class="brand-logo"><span class="brand-mark">ت</span><div><strong style="color:var(--navy-900)">تمويلك</strong><small style="color:var(--text-muted)">تحليل تمويل المشروعات الصغيرة</small></div></a>
        <nav class="landing-links"><a href="#services">القدرات الرئيسية</a><a href="#roles">أدوار المستخدمين</a><a href="#contact">تواصل معنا</a><a href="setup.php">تهيئة البيانات</a></nav>
        <div class="topbar-actions">
            ${user ? '<a href="dashboard.php" class="btn btn-primary">دخول لوحة التحكم</a>' : '<a href="login.php" class="btn btn-outline">تسجيل الدخول</a><a href="register.php" class="btn btn-primary">إنشاء حساب رائد أعمال</a>'}
        </div>
    </header>
    <section class="landing-hero">
        <div>
            <span class="hero-badge">منصة Fintech متكاملة لدعم قرارات التمويل</span>
            <h1>تحليل مالي دقيق <span>لقرارات تمويل مبنية على البيانات</span></h1>
            <p>اربط مشروعاتك الصغيرة بجهات التمويل والمحللين الماليين عبر منصة واحدة لإدارة الإيرادات والمصروفات، حساب الأقساط المتوقعة وتقييم المخاطر، وإصدار التقارير المالية الرسمية.</p>
            <div style="display:flex; gap:12px; flex-wrap:wrap;">
                <a href="${user ? 'dashboard.php' : 'login.php'}" class="btn btn-primary">ابدأ العمل الآن</a>
                <a href="register.php" class="btn btn-outline" style="background:rgba(255,255,255,0.1);color:#fff;border-color:rgba(255,255,255,0.25);">تسجيل صاحب مشروع جديد</a>
            </div>
        </div>
        <div class="hero-preview-card">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;"><strong style="color:var(--navy-900);">نموذج استرشادي لتحليل المشروع</strong><span class="badge badge-info">بيانات توضيحية</span></div>
            <div class="preview-row"><span>الإيرادات الشهرية</span><strong>145,000.00 ج.م</strong></div>
            <div class="preview-row"><span>المصروفات التشغيلية</span><strong>92,000.00 ج.م</strong></div>
            <div class="preview-row"><span>صافي الربح التقديري</span><strong class="text-profit">53,000.00 ج.م</strong></div>
            <div class="preview-row"><span>هامش الربح</span><strong>36.55%</strong></div>
            <div class="preview-row" style="border:none;"><span>القسط الشهري التقديري (36 شهرًا)</span><strong>13,190.40 ج.م</strong></div>
            <div class="alert alert-info" style="margin-top:12px;margin-bottom:0;font-size:12px;">المؤشرات التقديرية للاسترشاد ولا تمثل قرار تمويل رسميًا قبل مراجعة المحلل وجهة التمويل.</div>
        </div>
    </section>
    <section class="services-section" id="services">
        <h2 style="color:var(--navy-900); font-size:26px;">أقسام وقدرات النظام</h2>
        <div class="services-grid">
            <div class="service-card"><div style="font-size:28px;">🏢</div><h3>إدارة المشروعات والمصروفات</h3><p>توثيق رأس المال، الإيرادات، التكاليف، عدد العاملين، وسجل المصروفات التفصيلي لكل مشروع.</p></div>
            <div class="service-card"><div style="font-size:28px;">📈</div><h3>التحليل المالي ومؤشرات السداد</h3><p>حساب صافي الربح، هامش الربح، نسبة الالتزامات، القسط الشهري المتوقع، وتقييم المخاطر.</p></div>
            <div class="service-card"><div style="font-size:28px;">🏦</div><h3>إدارة جهات التمويل والقرارات</h3><p>ربط طلبات التمويل بشروط الجهات المانحة وإصدار القرارات النهائية (قبول، مشروط، رفض).</p></div>
            <div class="service-card"><div style="font-size:28px;">📑</div><h3>التقارير والطباعة والتصدير</h3><p>تقارير تفاعلية قابلة للبحث والتصفية والطباعة إلى PDF والتصدير المباشر إلى Excel (CSV).</p></div>
        </div>
    </section>
    <section class="services-section" id="contact" style="padding-top:10px;">
        <div class="card" style="max-width:780px;margin:0 auto;">
            <div class="card-header"><h2 class="card-title">تواصل معنا</h2><span class="badge badge-info">استفسارات ودعم المنصة</span></div>
            <div class="card-body">
                <div id="contactFeedback"></div>
                <form id="contactForm" class="form-grid">
                    <div class="form-group"><label class="form-label">الاسم الكامل *</label><input type="text" id="cntName" class="form-control" required></div>
                    <div class="form-group"><label class="form-label">البريد الإلكتروني *</label><input type="email" id="cntEmail" class="form-control" required></div>
                    <div class="form-group"><label class="form-label">رقم الهاتف</label><input type="text" id="cntPhone" class="form-control"></div>
                    <div class="form-group"><label class="form-label">موضوع الرسالة *</label><input type="text" id="cntSubject" class="form-control" required></div>
                    <div class="form-group full"><label class="form-label">نص الرسالة *</label><textarea id="cntMessage" class="form-control" required></textarea></div>
                    <div class="form-group full" style="align-items:flex-end;"><button type="submit" class="btn btn-primary">إرسال الرسالة</button></div>
                </form>
            </div>
        </div>
    </section>
    <footer style="background:var(--navy-950);color:#cbd5e1;text-align:center;padding:24px;font-size:13.5px;"><strong>تمويلك — ${esc(APP_NAME)}</strong> | © ${new Date().getFullYear()} جميع الحقوق محفوظة</footer>
    <script>
        document.getElementById('contactForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fb = document.getElementById('contactFeedback');
            const csrf = document.querySelector('meta[name="csrf-token"]')?.content || '';
            const showMsg = (txt, cls) => { fb.textContent = ''; const d = document.createElement('div'); d.className = 'alert ' + cls; d.textContent = txt; fb.appendChild(d); };
            try {
                const res = await fetch('api/contact.php', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrf }, body: JSON.stringify({ name: document.getElementById('cntName').value, email: document.getElementById('cntEmail').value, phone: document.getElementById('cntPhone').value, subject: document.getElementById('cntSubject').value, message: document.getElementById('cntMessage').value }) });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'تعذر إرسال الرسالة');
                showMsg(data.message, 'alert-success');
                document.getElementById('contactForm').reset();
            } catch (err) { showMsg(err.message, 'alert-danger'); }
        });
    </script>
</body></html>`;
}

function renderLoginPage(csrf, error = null, prefillEmail = '') {
    return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>تسجيل الدخول | ${esc(APP_SHORT_NAME)}</title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
</head>
<body class="auth-body">
    <div class="auth-wrapper">
        <aside class="auth-aside">
            <div>
                <div class="brand-logo" style="margin-bottom:20px;"><span class="brand-mark">ت</span><div><strong>تمويلك</strong><small>نظام تحليل تمويل المشروعات الصغيرة</small></div></div>
                <h2 style="font-size:24px;margin-bottom:10px;">مرحبًا بعودتك إلى منصة التمويل والتحليل المالي</h2>
                <p style="color:#cbd5e1;font-size:14px;">منصة متكاملة تربط رواد الأعمال بالمحللين الماليين وجهات التمويل وفق صلاحيات دقيقة وتقارير واضحة.</p>
            </div>
            ${APP_DEMO_MODE ? `<div class="demo-box">
                <strong style="display:block;margin-bottom:6px;">حسابات تجريبية للاختبار (وضع العرض التجريبي فقط)</strong>
                <button type="button" class="demo-btn" onclick="fillDemo('admin@tamweel.local')"><span>مدير النظام (Admin)</span><span>admin@tamweel.local</span></button>
                <button type="button" class="demo-btn" onclick="fillDemo('owner1@tamweel.local')"><span>صاحب مشروع (Project Owner)</span><span>owner1@tamweel.local</span></button>
                <button type="button" class="demo-btn" onclick="fillDemo('analyst@tamweel.local')"><span>محلل التمويل (Funding Analyst)</span><span>analyst@tamweel.local</span></button>
                <button type="button" class="demo-btn" onclick="fillDemo('entity1@tamweel.local')"><span>ممثل جهة التمويل (Entity Rep)</span><span>entity1@tamweel.local</span></button>
            </div>` : ''}
        </aside>
        <section class="auth-card">
            <h1 style="color:var(--navy-900);font-size:24px;margin-bottom:6px;">تسجيل الدخول</h1>
            <p style="color:var(--text-muted);font-size:14px;margin-bottom:22px;">أدخل بيانات حسابك للوصول إلى لوحة التحكم</p>
            ${error ? `<div class="alert alert-danger">${esc(error)}</div>` : ''}
            <form method="post" style="display:flex;flex-direction:column;gap:14px;">
                <input type="hidden" name="csrf_token" value="${esc(csrf)}">
                <div class="form-group"><label class="form-label" for="email">البريد الإلكتروني</label><input class="form-control" type="email" id="email" name="email" required value="${esc(prefillEmail)}" placeholder="example@tamweel.local"></div>
                <div class="form-group"><label class="form-label" for="password">كلمة المرور</label><input class="form-control" type="password" id="password" name="password" required placeholder="••••••••"></div>
                <button type="submit" class="btn btn-primary" style="width:100%;padding:12px;">دخول إلى النظام</button>
            </form>
            <div style="margin-top:20px;display:flex;justify-content:space-between;font-size:13.5px;color:var(--text-secondary);flex-wrap:wrap;gap:8px;">
                <span>ليس لديك حساب؟ <a href="register.php" style="color:var(--blue-600);font-weight:700;">إنشاء حساب صاحب مشروع</a></span>
                <a href="forgot_password.php" style="color:var(--blue-600);font-weight:700;">نسيت كلمة المرور؟</a>
                <a href="index.php" style="color:var(--text-muted);">الصفحة الرئيسية</a>
            </div>
        </section>
    </div>
    ${APP_DEMO_MODE ? `<script>function fillDemo(email){document.getElementById('email').value=email;document.getElementById('password').focus();}</script>` : ''}
</body></html>`;
}

function renderForgotPasswordPage(csrf, token = '', error = null, success = null, devResetLink = null) {
    return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><meta name="referrer" content="no-referrer">
    <title>استعادة كلمة المرور | ${esc(APP_SHORT_NAME)}</title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
</head>
<body class="auth-body">
    <div class="auth-card" style="max-width:540px;width:100%;border-radius:18px;">
        <h1 style="color:var(--navy-900);font-size:24px;margin-bottom:6px;">استعادة كلمة المرور</h1>
        <p style="color:var(--text-muted);font-size:14px;margin-bottom:20px;">${token ? 'أدخل كلمة المرور الجديدة لحسابك.' : 'أدخل بريدك الإلكتروني المسجل للحصول على رابط إعادة تعيين كلمة المرور.'}</p>
        ${error ? `<div class="alert alert-danger">${esc(error)}</div>` : ''}
        ${success ? `<div class="alert alert-success">${esc(success)}</div>` : ''}
        ${devResetLink ? `<div class="alert alert-info"><strong>وضع التشغيل المحلي (بدون خادم بريد SMTP):</strong><br><div style="margin-top:8px;"><a href="${esc(devResetLink)}" class="btn btn-sm btn-primary">فتح رابط إعادة تعيين كلمة المرور</a></div></div>` : ''}
        ${token ? `
            <form method="post" style="display:flex;flex-direction:column;gap:14px;">
                <input type="hidden" name="csrf_token" value="${esc(csrf)}">
                <div class="form-group"><label class="form-label">كلمة المرور الجديدة (8 أحرف فأكثر بأحرف وأرقام) *</label><input type="password" name="new_password" class="form-control" required minlength="8"></div>
                <div class="form-group"><label class="form-label">تأكيد كلمة المرور الجديدة *</label><input type="password" name="confirm_password" class="form-control" required minlength="8"></div>
                <button type="submit" class="btn btn-primary">حفظ كلمة المرور الجديدة</button>
            </form>
        ` : `
            <form method="post" style="display:flex;flex-direction:column;gap:14px;">
                <input type="hidden" name="csrf_token" value="${esc(csrf)}">
                <div class="form-group"><label class="form-label">البريد الإلكتروني المسجل *</label><input type="email" name="email" class="form-control" required placeholder="example@tamweel.local"></div>
                <button type="submit" class="btn btn-primary">إنشاء رابط الاستعادة</button>
            </form>
        `}
        <div style="margin-top:18px;text-align:center;font-size:13.5px;"><a href="login.php" style="color:var(--blue-600);font-weight:700;">العودة لتسجيل الدخول</a></div>
    </div>
</body></html>`;
}

function renderRegisterPage(csrf, error = null, values = {}) {
    return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>إنشاء حساب | ${esc(APP_SHORT_NAME)}</title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
</head>
<body class="auth-body">
    <div class="auth-card" style="max-width:620px;width:100%;border-radius:18px;">
        <h1 style="color:var(--navy-900);font-size:24px;margin-bottom:6px;">إنشاء حساب صاحب مشروع</h1>
        <p style="color:var(--text-muted);font-size:14px;margin-bottom:20px;">سجّل بياناتك لإضافة مشروعاتك الصغيرة وتقديم طلبات التمويل ومتابعة نتائج التحليل.</p>
        ${error ? `<div class="alert alert-danger">${esc(error)}</div>` : ''}
        <form method="post" class="form-grid">
            <input type="hidden" name="csrf_token" value="${esc(csrf)}">
            <div class="form-group full"><label class="form-label">الاسم الكامل *</label><input class="form-control" type="text" name="full_name" required value="${esc(values.full_name || '')}"></div>
            <div class="form-group"><label class="form-label">البريد الإلكتروني *</label><input class="form-control" type="email" name="email" required value="${esc(values.email || '')}"></div>
            <div class="form-group"><label class="form-label">رقم الهاتف *</label><input class="form-control" type="text" name="phone" required value="${esc(values.phone || '')}"></div>
            <div class="form-group"><label class="form-label">المدينة / المحافظة</label><input class="form-control" type="text" name="city" value="${esc(values.city || '')}"></div>
            <div class="form-group"><label class="form-label">الرقم القومي / الهوية</label><input class="form-control" type="text" name="national_id" value="${esc(values.national_id || '')}"></div>
            <div class="form-group"><label class="form-label">كلمة المرور *</label><input class="form-control" type="password" name="password" required minlength="6"></div>
            <div class="form-group"><label class="form-label">تأكيد كلمة المرور *</label><input class="form-control" type="password" name="confirm_password" required minlength="6"></div>
            <div class="form-group full"><button type="submit" class="btn btn-primary" style="width:100%;padding:12px;">إنشاء الحساب والدخول للنظام</button></div>
        </form>
        <div style="margin-top:18px;text-align:center;font-size:13.5px;">لديك حساب بالفعل؟ <a href="login.php" style="color:var(--blue-600);font-weight:700;">تسجيل الدخول</a></div>
    </div>
</body></html>`;
}

function renderSetupPage(message = null, csrf = '') {
    return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>تهيئة النظام | ${esc(APP_SHORT_NAME)}</title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/app.css">
</head>
<body class="auth-body">
    <div class="auth-card" style="max-width:650px;width:100%;border-radius:18px;">
        <h1 style="color:var(--navy-900);margin-bottom:8px;">تهيئة قاعدة البيانات المحلية والبيانات التجريبية</h1>
        <p style="color:var(--text-secondary);margin-bottom:18px;">يعمل الخادم حاليًا بوضع التشغيل المحلي على المنفذ ${PORT} مع تخزين البيانات في <code>database/local_store.json</code>.</p>
        ${message ? `<div class="alert alert-success">${esc(message)}</div><a href="login.php" class="btn btn-primary" style="margin-bottom:14px;">الانتقال إلى تسجيل الدخول</a>` : ''}
        <form method="post"><input type="hidden" name="csrf_token" value="${esc(csrf)}"><button type="submit" class="btn btn-navy">إعادة ضبط وتهيئة البيانات التجريبية الآن</button> <a href="login.php" class="btn btn-outline">العودة لتسجيل الدخول</a></form>
    </div>
</body></html>`;
}

function renderForbiddenPage() {
    return `<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>غير مصرح بالوصول</title><link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet"><link rel="stylesheet" href="assets/css/app.css"></head><body class="auth-body"><div class="auth-card" style="max-width:520px;text-align:center;"><div class="badge badge-danger" style="margin-bottom:14px;">خطأ 403 — صلاحية غير كافية</div><h1 style="margin-bottom:10px;color:var(--navy-900);">عذرًا، لا تملك صلاحية الوصول لهذه الصفحة</h1><p style="color:var(--text-muted);margin-bottom:24px;">تم التحقق من صلاحيات حسابك على الخادم وتبين أن هذا القسم مخصص لأدوار أخرى داخل النظام.</p><a href="dashboard.php" class="btn btn-primary">العودة إلى لوحة التحكم</a></div></body></html>`;
}

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.svg': 'image/svg+xml',
};

const server = http.createServer(async (req, res) => {
    const parsed = url.parse(req.url, true);
    let pathname;
    try {
        pathname = decodeURIComponent(parsed.pathname || '/');
    } catch {
        res.writeHead(400, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('400 Bad Request');
    }
    if (pathname === '/') pathname = '/index.php';

    const method = req.method.toUpperCase();
    const clientIp = String(req.socket?.remoteAddress || '127.0.0.1');
    const session = getSession(req, res);
    const store = loadStore();
    const user = getCurrentUser(store, session);

    // 1. الملفات الثابتة: مسموح فقط بمجلد /assets/ لمنع تسريب قاعدة البيانات أو المرفقات أو كود PHP
    if (!pathname.toLowerCase().endsWith('.php')) {
        const assetsRoot = path.resolve(ROOT, 'assets');
        if (pathname.startsWith('/assets/')) {
            const rel = pathname.slice('/assets/'.length);
            const fullPath = path.resolve(assetsRoot, rel);
            if (fullPath.startsWith(assetsRoot + path.sep) && fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
                const ext = path.extname(fullPath).toLowerCase();
                res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
                fs.createReadStream(fullPath).pipe(res);
                return;
            }
        }
        res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('404 Not Found');
        return;
    }

    let rawBody = '';
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
        try {
            rawBody = await readBody(req);
        } catch (err) {
            if (err && err.message === 'PAYLOAD_TOO_LARGE') {
                return sendJson(res, { success: false, message: 'حجم الطلب يتجاوز الحد الأقصى المسموح.' }, 413);
            }
            return sendJson(res, { success: false, message: 'تعذر قراءة بيانات الطلب.' }, 400);
        }
    }
    const input = parseBodyParams(req, rawBody);

    // 2. مسارات API
    if (pathname.startsWith('/api/')) {
        if (pathname === '/api/contact.php' && method === 'POST') {
            const cToken = req.headers['x-csrf-token'] || input.csrf_token || '';
            if (!cToken || cToken !== session.data.csrf) {
                return sendJson(res, { success: false, message: 'انتهت صلاحية رمز الأمان (CSRF)، يرجى تحديث الصفحة.' }, 419);
            }
            if (!checkRateLimit('contact', clientIp, 5, 15 * 60 * 1000)) {
                return sendJson(res, { success: false, message: 'تم إرسال عدة رسائل مؤخرًا. يرجى المحاولة لاحقًا.' }, 429);
            }
            const name = String(input.name || '').trim();
            const email = String(input.email || '').trim().toLowerCase();
            const phone = String(input.phone || '').trim();
            const subject = String(input.subject || '').trim();
            const message = String(input.message || '').trim();
            if (!name || !email.includes('@') || !subject || !message) {
                return sendJson(res, { success: false, message: 'يرجى إدخال الاسم والبريد الإلكتروني الصحيح والموضوع ونص الرسالة.' }, 422);
            }
            const msg = { id: nextId(store.contact_messages), name, email, phone: phone || null, subject, message, is_read: 0, created_at: new Date().toISOString().slice(0, 19).replace('T', ' ') };
            store.contact_messages.push(msg);
            notifyRole(store, 'admin', `رسالة تواصل جديدة: ${subject}`, `مرسلة من ${name} (${email}).`, 'users.php#contactMessagesCard');
            saveStore(store);
            return sendJson(res, { success: true, message: 'تم استلام رسالتك بنجاح، سيتواصل معك فريق المنصة قريبًا.', id: msg.id }, 201);
        }
        if (!user) return sendJson(res, { success: false, message: 'يجب تسجيل الدخول للوصول إلى هذه الخدمة.' }, 401);
        if (method !== 'GET' && method !== 'HEAD') {
            const token = req.headers['x-csrf-token'] || input.csrf_token || '';
            if (!token || token !== session.data.csrf) {
                return sendJson(res, { success: false, message: 'انتهت صلاحية رمز الأمان (CSRF)، يرجى تحديث الصفحة.' }, 419);
            }
        }

        if (pathname === '/api/dashboard.php') {
            const authReqs = getAuthorizedRequests(store, user);
            const authProjs = store.projects.filter(p => canAccessProject(store, p.id, user));
            const statusMap = {};
            authReqs.forEach(r => { statusMap[r.status] = (statusMap[r.status] || 0) + 1; });
            return sendJson(res, {
                success: true,
                kpis: {
                    total_projects: authProjs.length,
                    total_requests: authReqs.length,
                    in_review_count: authReqs.filter(r => ['pending', 'under_study', 'analyzed'].includes(r.status)).length,
                    approved_count: authReqs.filter(r => ['approved', 'conditional'].includes(r.status)).length,
                    rejected_count: authReqs.filter(r => r.status === 'rejected').length,
                    total_requested_amount: authReqs.reduce((s, r) => s + Number(r.requested_amount || 0), 0),
                },
                charts: {
                    status_breakdown: Object.entries(statusMap).map(([status, cnt]) => ({ status, cnt })),
                    projects_financials: authProjs.slice(-6).reverse().map(p => ({ id: p.id, name: p.name, revenues: p.revenues, costs: p.costs, net_profit: p.net_profit })),
                },
                recent_requests: authReqs.slice(-6).reverse().map(r => enrichRequest(store, r)),
            });
        }

        if (pathname === '/api/users.php') {
            if (method === 'GET' && parsed.query.mode === 'owners') {
                if (!['admin', 'analyst'].includes(user.role)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                const owners = store.users.filter(u => {
                    if (u.role !== 'project_owner') return false;
                    if (user.role === 'analyst') {
                        return store.funding_requests.some(fr => fr.user_id === u.id && (fr.assigned_analyst_id === user.id || fr.assigned_analyst_id === null));
                    }
                    return true;
                }).map(u => {
                    const ps = store.projects.filter(p => p.user_id === u.id);
                    const rs = store.funding_requests.filter(r => r.user_id === u.id);
                    return { id: u.id, full_name: u.full_name, email: u.email, phone: u.phone, city: u.city, national_id: user.role === 'admin' ? u.national_id : maskSensitive(u.national_id), job_title: u.job_title, status: u.status, projects_count: ps.length, total_capital: ps.reduce((s, p) => s + Number(p.capital || 0), 0), requests_count: rs.length };
                }).reverse();
                return sendJson(res, { success: true, owners });
            }
            if (user.role !== 'admin') return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
            if (method === 'GET') {
                const users = store.users.map(u => {
                    const ent = u.financing_entity_id ? store.financing_entities.find(e => e.id === u.financing_entity_id) : null;
                    return { id: u.id, full_name: u.full_name, email: u.email, phone: u.phone, role: u.role, financing_entity_id: u.financing_entity_id, financing_entity_name: ent ? ent.name : null, job_title: u.job_title, national_id: u.national_id, city: u.city, status: u.status, projects_count: store.projects.filter(p => p.user_id === u.id).length };
                }).reverse();
                return sendJson(res, { success: true, users, entities: store.financing_entities.map(e => ({ id: e.id, name: e.name })) });
            }
            if (method === 'POST') {
                const email = String(input.email || '').trim().toLowerCase();
                if (!input.full_name || !email.includes('@') || !input.phone || String(input.password || '').length < 6) {
                    return sendJson(res, { success: false, message: 'يرجى استيفاء الاسم والبريد الصحيح والهاتف وكلمة المرور (6 أحرف فأكثر).' }, 422);
                }
                if (store.users.some(u => u.email === email)) return sendJson(res, { success: false, message: 'البريد الإلكتروني مستخدم بالفعل.' }, 409);
                const role = ROLE_LABELS[input.role] ? input.role : 'project_owner';
                const entityId = role === 'entity_rep' ? Number(input.financing_entity_id || 0) : null;
                if (role === 'entity_rep' && !entityId) return sendJson(res, { success: false, message: 'يرجى اختيار جهة التمويل لممثل الجهة.' }, 422);
                const newUser = { id: nextId(store.users), full_name: String(input.full_name).trim(), email, phone: String(input.phone).trim(), password_hash: hashPassword(String(input.password)), role, financing_entity_id: entityId, job_title: input.job_title || null, national_id: input.national_id || null, city: input.city || null, status: input.status === 'inactive' ? 'inactive' : 'active', created_at: new Date().toISOString().slice(0, 19).replace('T', ' ') };
                store.users.push(newUser);
                logActivity(store, user.id, 'إضافة_مستخدم', 'users', newUser.id, `إنشاء حساب ${newUser.full_name}`);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم إضافة المستخدم بنجاح.', id: newUser.id }, 201);
            }
            if (method === 'PUT') {
                const id = Number(input.id || 0);
                const target = store.users.find(u => u.id === id);
                if (!target) return sendJson(res, { success: false, message: 'المستخدم غير موجود.' }, 404);
                const email = String(input.email || '').trim().toLowerCase();
                if (id === user.id && (input.role !== 'admin' || input.status === 'inactive')) return sendJson(res, { success: false, message: 'لا يمكنك تعطيل حسابك الحالي.' }, 422);
                if (store.users.some(u => u.email === email && u.id !== id)) return sendJson(res, { success: false, message: 'البريد الإلكتروني مستخدم لحساب آخر.' }, 409);
                target.full_name = String(input.full_name || target.full_name).trim();
                target.email = email;
                target.phone = String(input.phone || target.phone).trim();
                target.role = ROLE_LABELS[input.role] ? input.role : target.role;
                target.financing_entity_id = target.role === 'entity_rep' ? Number(input.financing_entity_id || 0) : null;
                target.job_title = input.job_title || null;
                target.city = input.city || null;
                target.status = input.status === 'inactive' ? 'inactive' : 'active';
                if (input.password && String(input.password).length >= 6) target.password_hash = hashPassword(String(input.password));
                logActivity(store, user.id, 'تعديل_مستخدم', 'users', id, `تعديل بيانات ${target.full_name}`);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تحديث بيانات المستخدم بنجاح.' });
            }
            if (method === 'DELETE') {
                const id = Number(input.id || parsed.query.id || 0);
                if (id === user.id) return sendJson(res, { success: false, message: 'لا يمكن حذف حسابك الحالي.' }, 422);
                store.users = store.users.filter(u => u.id !== id);
                logActivity(store, user.id, 'حذف_مستخدم', 'users', id, `حذف المستخدم #${id}`);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حذف الحساب بنجاح.' });
            }
        }

        if (pathname === '/api/projects.php') {
            if (method === 'GET') {
                let projs = store.projects.filter(p => canAccessProject(store, p.id, user));
                if (parsed.query.owner_id && ['admin', 'analyst'].includes(user.role)) {
                    projs = projs.filter(p => p.user_id === Number(parsed.query.owner_id));
                }
                const out = [...projs].reverse().map(p => {
                    const owner = store.users.find(u => u.id === p.user_id) || {};
                    return {
                        ...p,
                        owner_name: owner.full_name || '',
                        owner_phone: owner.phone || '',
                        owner_email: owner.email || '',
                        logged_expenses_total: store.expenses.filter(e => e.project_id === p.id).reduce((s, e) => s + Number(e.amount || 0), 0),
                        logged_revenues_total: store.revenues.filter(r => r.project_id === p.id).reduce((s, r) => s + Number(r.amount || 0), 0),
                        requests_count: store.funding_requests.filter(r => r.project_id === p.id).length,
                    };
                });
                const owners = user.role === 'admin' ? store.users.filter(u => u.role === 'project_owner' && u.status === 'active').map(u => ({ id: u.id, full_name: u.full_name, email: u.email })) : [];
                return sendJson(res, { success: true, projects: out, owners });
            }
            if (!['admin', 'project_owner'].includes(user.role)) return sendJson(res, { success: false, message: 'لا تملك صلاحية التعديل على المشروعات.' }, 403);
            if (method === 'POST') {
                const rev = Number(input.revenues || 0), cost = Number(input.costs || 0), cap = Number(input.capital || 0);
                if (!input.name || !input.sector || !input.location || !input.established_date || !input.description) return sendJson(res, { success: false, message: 'يرجى إكمال كافة بيانات المشروع.' }, 422);
                const newP = {
                    id: nextId(store.projects),
                    user_id: user.role === 'admin' && input.user_id ? Number(input.user_id) : user.id,
                    name: String(input.name).trim(),
                    description: String(input.description).trim(),
                    sector: String(input.sector).trim(),
                    location: String(input.location).trim(),
                    established_date: String(input.established_date),
                    capital: cap, revenues: rev, costs: cost, net_profit: Math.round((rev - cost) * 100) / 100,
                    employees_count: Math.max(1, Number(input.employees_count || 1)),
                    status: user.role === 'admin' && PROJECT_STATUSES[input.status] ? input.status : 'active',
                };
                store.projects.push(newP);
                logActivity(store, user.id, 'إضافة_مشروع', 'projects', newP.id, `إضافة مشروع: ${newP.name}`);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حفظ بيانات المشروع بنجاح.', id: newP.id }, 201);
            }
            if (method === 'PUT') {
                const id = Number(input.id || 0);
                const p = store.projects.find(x => x.id === id);
                if (!p) return sendJson(res, { success: false, message: 'المشروع غير موجود.' }, 404);
                if (user.role === 'project_owner' && p.user_id !== user.id) return sendJson(res, { success: false, message: 'غير مصرح لك بتعديل مشروع لا تملكه.' }, 403);
                p.name = String(input.name || p.name).trim();
                p.description = String(input.description || p.description).trim();
                p.sector = String(input.sector || p.sector).trim();
                p.location = String(input.location || p.location).trim();
                p.established_date = String(input.established_date || p.established_date);
                p.capital = Number(input.capital || 0);
                p.revenues = Number(input.revenues || 0);
                p.costs = Number(input.costs || 0);
                p.net_profit = Math.round((p.revenues - p.costs) * 100) / 100;
                p.employees_count = Math.max(1, Number(input.employees_count || 1));
                if (user.role === 'admin') {
                    if (input.user_id) p.user_id = Number(input.user_id);
                    if (PROJECT_STATUSES[input.status]) p.status = input.status;
                }
                logActivity(store, user.id, 'تعديل_مشروع', 'projects', id, `تعديل المشروع: ${p.name}`);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تحديث بيانات المشروع بنجاح.' });
            }
            if (method === 'DELETE') {
                const id = Number(input.id || parsed.query.id || 0);
                const p = store.projects.find(x => x.id === id);
                if (!p) return sendJson(res, { success: false, message: 'المشروع غير موجود.' }, 404);
                if (user.role === 'project_owner' && p.user_id !== user.id) return sendJson(res, { success: false, message: 'غير مصرح لك بحذف مشروع لا تملكه.' }, 403);
                if (store.funding_requests.some(r => r.project_id === id)) {
                    return sendJson(res, { success: false, message: 'لا يمكن حذف مشروع مرتبط بطلبات أو عقود تمويل حفاظًا على السجلات المالية.' }, 409);
                }
                store.projects = store.projects.filter(x => x.id !== id);
                store.expenses = store.expenses.filter(e => e.project_id !== id);
                store.revenues = store.revenues.filter(r => r.project_id !== id);
                logActivity(store, user.id, 'حذف_مشروع', 'projects', id, `حذف المشروع: ${p.name}`);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حذف المشروع بنجاح.' });
            }
        }

        if (pathname === '/api/expenses.php') {
            if (!['admin', 'project_owner', 'analyst'].includes(user.role)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
            if (method === 'GET') {
                const exps = store.expenses.filter(e => canAccessProject(store, e.project_id, user)).reverse().map(e => {
                    const p = store.projects.find(x => x.id === e.project_id) || {};
                    const u = store.users.find(x => x.id === e.recorded_by) || {};
                    return { ...e, project_name: p.name || '', project_owner_id: p.user_id, recorded_by_name: u.full_name || '' };
                });
                const projects = store.projects.filter(p => canAccessProject(store, p.id, user)).map(p => ({ id: p.id, name: p.name }));
                return sendJson(res, { success: true, expenses: exps, projects });
            }
            if (!['admin', 'project_owner'].includes(user.role)) return sendJson(res, { success: false, message: 'التعديل على المصروفات متاح لصاحب المشروع أو المدير فقط.' }, 403);
            if (method === 'POST') {
                const projectId = Number(input.project_id || 0);
                if (user.role === 'project_owner' && !canAccessProject(store, projectId, user)) return sendJson(res, { success: false, message: 'غير مصرح لك بهذا المشروع.' }, 403);
                const newE = { id: nextId(store.expenses), project_id: projectId, recorded_by: user.id, expense_type: String(input.expense_type || ''), amount: Number(input.amount || 0), expense_date: String(input.expense_date || ''), description: input.description || null };
                store.expenses.push(newE);
                logActivity(store, user.id, 'تسجيل_مصروف', 'expenses', newE.id, `مصروف ${newE.expense_type} بقيمة ${newE.amount}`);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تسجيل المصروف بنجاح.', id: newE.id }, 201);
            }
            if (method === 'PUT') {
                const id = Number(input.id || 0);
                const ex = store.expenses.find(e => e.id === id);
                if (!ex) return sendJson(res, { success: false, message: 'المصروف غير موجود.' }, 404);
                if (user.role === 'project_owner' && !canAccessProject(store, ex.project_id, user)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                const newProjId = Number(input.project_id || ex.project_id);
                if (user.role === 'project_owner' && !canAccessProject(store, newProjId, user)) return sendJson(res, { success: false, message: 'غير مصرح لك بربط المصروف بمشروع لا تملكه.' }, 403);
                ex.project_id = newProjId;
                ex.expense_type = String(input.expense_type || ex.expense_type);
                ex.amount = Number(input.amount || ex.amount);
                ex.expense_date = String(input.expense_date || ex.expense_date);
                ex.description = input.description || null;
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تحديث المصروف بنجاح.' });
            }
            if (method === 'DELETE') {
                const id = Number(input.id || parsed.query.id || 0);
                const ex = store.expenses.find(e => e.id === id);
                if (!ex) return sendJson(res, { success: false, message: 'المصروف غير موجود.' }, 404);
                if (user.role === 'project_owner' && !canAccessProject(store, ex.project_id, user)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                store.expenses = store.expenses.filter(e => e.id !== id);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حذف المصروف بنجاح.' });
            }
        }

        if (pathname === '/api/financing_entities.php') {
            if (method === 'GET') {
                const list = store.financing_entities.filter(e => user.role === 'admin' || e.status === 'active').reverse();
                return sendJson(res, { success: true, entities: list });
            }
            if (user.role !== 'admin') return sendJson(res, { success: false, message: 'إدارة جهات التمويل للمدير فقط.' }, 403);
            if (method === 'POST') {
                const ent = { id: nextId(store.financing_entities), name: input.name, entity_type: input.entity_type || 'مؤسسة تمويل', contact_person: input.contact_person, email: input.email, phone: input.phone, address: input.address || null, financing_types: input.financing_types, min_amount: Number(input.min_amount || 0), max_amount: Number(input.max_amount || 0), annual_rate_percent: Number(input.annual_rate_percent || 12), max_term_months: Number(input.max_term_months || 36), conditions: input.conditions || null, status: input.status === 'inactive' ? 'inactive' : 'active' };
                store.financing_entities.push(ent);
                logActivity(store, user.id, 'إضافة_جهة_تمويل', 'financing_entities', ent.id, ent.name);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تمت إضافة جهة التمويل بنجاح.', id: ent.id }, 201);
            }
            if (method === 'PUT') {
                const ent = store.financing_entities.find(e => e.id === Number(input.id));
                if (!ent) return sendJson(res, { success: false, message: 'الجهة غير موجودة.' }, 404);
                Object.assign(ent, { name: input.name, entity_type: input.entity_type, contact_person: input.contact_person, email: input.email, phone: input.phone, address: input.address || null, financing_types: input.financing_types, min_amount: Number(input.min_amount), max_amount: Number(input.max_amount), annual_rate_percent: Number(input.annual_rate_percent), max_term_months: Number(input.max_term_months), conditions: input.conditions || null, status: input.status === 'inactive' ? 'inactive' : 'active' });
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تحديث بيانات جهة التمويل بنجاح.' });
            }
            if (method === 'DELETE') {
                const id = Number(input.id || parsed.query.id || 0);
                if (store.funding_requests.some(r => r.financing_entity_id === id)) return sendJson(res, { success: false, message: 'لا يمكن حذف جهة مرتبطة بطلبات تمويل.' }, 409);
                store.financing_entities = store.financing_entities.filter(e => e.id !== id);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حذف جهة التمويل بنجاح.' });
            }
        }

        if (pathname === '/api/funding_requests.php') {
            const authReqs = getAuthorizedRequests(store, user);
            if (method === 'GET') {
                if (parsed.query.id) {
                    const reqObj = authReqs.find(r => r.id === Number(parsed.query.id));
                    if (!reqObj) return sendJson(res, { success: false, message: 'الطلب غير موجود أو غير مصرح.' }, 404);
                    let analysis = store.financial_analyses.find(a => a.funding_request_id === reqObj.id) || null;
                    if (analysis) {
                        const anUser = store.users.find(u => u.id === analysis.analyst_id) || {};
                        analysis = { ...analysis, analyst_name: anUser.full_name || '' };
                        if (user.role === 'project_owner' && Number(analysis.visible_to_owner) !== 1) analysis = null;
                    }
                    let decision = store.financing_decisions.find(d => d.funding_request_id === reqObj.id) || null;
                    if (decision) {
                        const rep = store.users.find(u => u.id === decision.entity_rep_id) || {};
                        decision = { ...decision, rep_name: rep.full_name || '' };
                    }
                    const kycRaw = store.customer_kyc.find(k => k.user_id === reqObj.user_id) || null;
                    const kyc = kycRaw ? { verification_status: kycRaw.verification_status, bank_name: kycRaw.bank_name, iban_masked: maskSensitive(kycRaw.iban) } : null;
                    const kyb = store.project_legal_docs.find(d => d.project_id === reqObj.project_id) || null;
                    return sendJson(res, { success: true, request: enrichRequest(store, reqObj), analysis, decision, kyc, kyb });
                }
                const projects = user.role === 'project_owner'
                    ? store.projects.filter(p => p.user_id === user.id && p.status !== 'archived').map(p => ({ id: p.id, name: p.name }))
                    : (user.role === 'admin' ? store.projects.filter(p => p.status !== 'archived').map(p => ({ id: p.id, name: p.name })) : []);
                const analysts = user.role === 'admin' ? store.users.filter(u => u.role === 'analyst' && u.status === 'active').map(u => ({ id: u.id, full_name: u.full_name })) : [];
                return sendJson(res, {
                    success: true,
                    requests: [...authReqs].reverse().map(r => enrichRequest(store, r)),
                    projects,
                    entities: store.financing_entities.filter(e => e.status === 'active'),
                    analysts,
                });
            }
            if (method === 'POST') {
                if (!['admin', 'project_owner'].includes(user.role)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                const proj = store.projects.find(p => p.id === Number(input.project_id));
                const ent = store.financing_entities.find(e => e.id === Number(input.financing_entity_id) && e.status === 'active');
                if (!proj || !ent) return sendJson(res, { success: false, message: 'المشروع أو جهة التمويل غير متاحة.' }, 422);
                if (user.role === 'project_owner' && proj.user_id !== user.id) return sendJson(res, { success: false, message: 'لا يمكنك تقديم طلب لمشروع لا تملكه.' }, 403);
                if (user.role === 'project_owner') {
                    const kycRow = store.customer_kyc.find(k => k.user_id === user.id);
                    if (!kycRow || Number(kycRow.legal_consent) !== 1) {
                        return sendJson(res, { success: false, message: 'يجب استكمال بيانات الهوية والحساب البنكي والموافقة القانونية في صفحة "الملف القانوني والبنكي" قبل تقديم طلب التمويل.' }, 422);
                    }
                    if (kycRow.verification_status !== 'verified') {
                        return sendJson(res, { success: false, message: 'يجب اعتماد ملف التحقق الشخصي والبنكي (KYC) قبل تقديم طلب التمويل.' }, 422);
                    }
                    const kybRow = store.project_legal_docs.find(d => d.project_id === proj.id);
                    const miss = [];
                    if (!kybRow || !kybRow.cr_document_file) miss.push('السجل التجاري');
                    if (!kybRow || !kybRow.tax_document_file) miss.push('السجل/البطاقة الضريبية');
                    if (!kybRow || !kybRow.monthly_income_proof_file) miss.push('إثبات الدخل الشهري');
                    if (!kybRow || !kybRow.capital_proof_file) miss.push('إثبات رأس المال');
                    if (miss.length) {
                        return sendJson(res, { success: false, message: 'لا يمكن تقديم طلب التمويل قبل إرفاق مستندات ضمان السداد للمشروع: ' + miss.join('، ') + '.' }, 422);
                    }
                    if (kybRow.verification_status !== 'verified') {
                        return sendJson(res, { success: false, message: 'يجب اعتماد المستندات القانونية للمشروع (KYB) قبل تقديم طلب التمويل.' }, 422);
                    }
                }
                const amt = Number(input.requested_amount || 0), months = Number(input.repayment_months || 0);
                if (amt < ent.min_amount || amt > ent.max_amount) return sendJson(res, { success: false, message: `مبلغ التمويل يجب أن يكون بين ${formatMoney(ent.min_amount)} و ${formatMoney(ent.max_amount)}.` }, 422);
                if (months <= 0 || months > ent.max_term_months) return sendJson(res, { success: false, message: `مدة السداد تتجاوز الحد الأقصى (${ent.max_term_months} شهرًا).` }, 422);
                const id = nextId(store.funding_requests);
                const code = `FR-${new Date().getFullYear()}-${String(id).padStart(4, '0')}`;
                const assignedAnalystId = user.role === 'admin' && input.assigned_analyst_id ? Number(input.assigned_analyst_id) : null;
                store.funding_requests.push({ id, request_code: code, project_id: proj.id, user_id: proj.user_id, financing_entity_id: ent.id, assigned_analyst_id: assignedAnalystId, requested_amount: amt, repayment_months: months, purpose: String(input.purpose || ''), request_date: input.request_date || new Date().toISOString().slice(0, 10), status: assignedAnalystId ? 'under_study' : 'pending', notes: input.notes || null });
                if (proj.status === 'active') proj.status = 'under_study';
                logActivity(store, user.id, 'تقديم_طلب_تمويل', 'funding_requests', id, `تقديم الطلب ${code}`);
                notifyRole(store, 'admin', `طلب تمويل جديد ${code}`, `تم تقديم طلب تمويل جديد بمبلغ ${formatMoney(amt)}.`, 'requests.php');
                notifyRole(store, 'entity_rep', `طلب تمويل وارد ${code}`, 'تم استلام طلب تمويل جديد موجه لجهة التمويل الخاصة بكم.', 'requests.php', ent.id);
                if (assignedAnalystId) addNotification(store, assignedAnalystId, `تم إسناد الطلب ${code} إليك`, 'يرجى مراجعة الطلب وإعداد التحليل المالي.', `analysis.php?request_id=${id}`);
                saveStore(store);
                return sendJson(res, { success: true, message: `تم تقديم طلب التمويل بنجاح برقم ${code}.`, id }, 201);
            }
            if (method === 'PUT') {
                const reqObj = authReqs.find(r => r.id === Number(input.id));
                if (!reqObj) return sendJson(res, { success: false, message: 'الطلب غير موجود أو غير مصرح.' }, 404);
                if (user.role === 'entity_rep') return sendJson(res, { success: false, message: 'غير مصرح بتعديل الطلب.' }, 403);
                if (user.role === 'analyst') {
                    if (['approved', 'conditional', 'rejected', 'cancelled'].includes(reqObj.status)) {
                        return sendJson(res, { success: false, message: 'لا يمكن تغيير حالة طلب تم البت فيه نهائيًا أو إلغاؤه.' }, 422);
                    }
                    reqObj.assigned_analyst_id = user.id;
                    reqObj.status = 'under_study';
                    saveStore(store);
                    return sendJson(res, { success: true, message: 'تم استلام طلب التمويل للمراجعة والتحليل المالي.' });
                }
                if (user.role === 'project_owner') {
                    if (!['pending', 'under_study'].includes(reqObj.status)) {
                        return sendJson(res, { success: false, message: 'لا يمكن تعديل أو إلغاء الطلب بعد مرحلة التحليل أو القرار النهائي.' }, 422);
                    }
                    if (input.action === 'cancel' || input.status === 'cancelled') {
                        reqObj.status = 'cancelled';
                        saveStore(store);
                        return sendJson(res, { success: true, message: 'تم إلغاء طلب التمويل بنجاح.' });
                    }
                    if (reqObj.status !== 'pending') return sendJson(res, { success: false, message: 'لا يمكن تعديل الطلب بعد بدء الدراسة.' }, 422);
                    reqObj.requested_amount = Number(input.requested_amount || reqObj.requested_amount);
                    reqObj.repayment_months = Number(input.repayment_months || reqObj.repayment_months);
                    reqObj.purpose = String(input.purpose || reqObj.purpose);
                    reqObj.notes = input.notes || null;
                    saveStore(store);
                    return sendJson(res, { success: true, message: 'تم تحديث طلب التمويل بنجاح.' });
                }
                if (user.role === 'admin') {
                    reqObj.assigned_analyst_id = input.assigned_analyst_id ? Number(input.assigned_analyst_id) : null;
                    reqObj.status = REQUEST_STATUSES[input.status] ? input.status : reqObj.status;
                    if (reqObj.assigned_analyst_id && reqObj.status === 'pending') reqObj.status = 'under_study';
                    reqObj.requested_amount = Number(input.requested_amount || reqObj.requested_amount);
                    reqObj.repayment_months = Number(input.repayment_months || reqObj.repayment_months);
                    reqObj.purpose = String(input.purpose || reqObj.purpose);
                    reqObj.notes = input.notes || null;
                    saveStore(store);
                    return sendJson(res, { success: true, message: 'تم تحديث بيانات طلب التمويل بنجاح.' });
                }
            }
            if (method === 'DELETE') {
                if (!['admin', 'project_owner'].includes(user.role)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                const id = Number(input.id || parsed.query.id || 0);
                const reqObj = authReqs.find(r => r.id === id);
                if (!reqObj) return sendJson(res, { success: false, message: 'الطلب غير موجود.' }, 404);
                if (user.role === 'project_owner' && !['pending', 'cancelled'].includes(reqObj.status)) {
                    return sendJson(res, { success: false, message: 'يمكن حذف الطلب فقط إذا كان جديدًا أو ملغى.' }, 422);
                }
                if (store.financing_decisions.some(d => d.funding_request_id === id) || store.loan_repayments.some(lr => lr.funding_request_id === id)) {
                    return sendJson(res, { success: false, message: 'لا يمكن حذف طلب تمويل مرتبط بقرار رسمي أو جدول أقساط سداد.' }, 409);
                }
                store.funding_requests = store.funding_requests.filter(r => r.id !== id);
                store.financial_analyses = store.financial_analyses.filter(a => a.funding_request_id !== id);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حذف طلب التمويل بنجاح.' });
            }
        }

        if (pathname === '/api/financial_analyses.php') {
            const authReqs = getAuthorizedRequests(store, user);
            if (method === 'GET') {
                const analyses = store.financial_analyses.filter(fa => {
                    const fr = store.funding_requests.find(r => r.id === fa.funding_request_id);
                    if (!fr) return false;
                    if (user.role === 'admin') return true;
                    if (user.role === 'project_owner') return fr.user_id === user.id && Number(fa.visible_to_owner) === 1;
                    if (user.role === 'analyst') return fr.assigned_analyst_id === user.id || fr.assigned_analyst_id === null || fa.analyst_id === user.id;
                    if (user.role === 'entity_rep') return fr.financing_entity_id === user.financing_entity_id;
                    return false;
                }).reverse().map(fa => {
                    const fr = enrichRequest(store, store.funding_requests.find(r => r.id === fa.funding_request_id));
                    const an = store.users.find(u => u.id === fa.analyst_id) || {};
                    return { ...fa, request_code: fr.request_code, requested_amount: fr.requested_amount, repayment_months: fr.repayment_months, request_status: fr.status, project_id: fr.project_id, project_name: fr.project_name, sector: fr.project_sector, entity_name: fr.entity_name, entity_rate: fr.entity_rate, owner_name: fr.owner_name, analyst_name: an.full_name || '' };
                });
                const requests = ['admin', 'analyst'].includes(user.role)
                    ? authReqs.filter(r => r.status !== 'cancelled').reverse().map(r => {
                        const er = enrichRequest(store, r);
                        er.logged_expenses_total = store.expenses.filter(e => e.project_id === r.project_id).reduce((s, e) => s + Number(e.amount || 0), 0);
                        er.logged_revenues_total = store.revenues.filter(rv => rv.project_id === r.project_id).reduce((s, rv) => s + Number(rv.amount || 0), 0);
                        return er;
                    })
                    : [];
                return sendJson(res, { success: true, analyses, requests });
            }
            if (!['admin', 'analyst'].includes(user.role)) return sendJson(res, { success: false, message: 'التحليل المالي متاح للمحلل أو المدير فقط.' }, 403);
            if (input.action === 'preview') {
                const prevMonths = Math.min(360, Math.max(1, Number(input.repayment_months || 12)));
                const prevRate = Math.max(0, Math.min(100, Number(input.assumed_annual_rate ?? DEFAULT_ANNUAL_RATE_PERCENT)));
                const metrics = calculateFinancialMetrics(Math.max(0, Number(input.total_revenues || 0)), Math.max(0, Number(input.total_expenses || 0)), Math.max(0, Number(input.requested_amount || 0)), prevMonths, prevRate, Math.max(0, Number(input.existing_obligations || 0)));
                return sendJson(res, { success: true, metrics });
            }
            const reqObj = authReqs.find(r => r.id === Number(input.funding_request_id));
            if (!reqObj) return sendJson(res, { success: false, message: 'طلب التمويل غير موجود أو غير مسند إليك.' }, 404);
            if (['approved', 'conditional', 'rejected', 'cancelled'].includes(reqObj.status)) {
                return sendJson(res, { success: false, message: 'لا يمكن تعديل التحليل المالي لطلب صدر بشأنه قرار نهائي أو تم إلغاؤه.' }, 422);
            }
            const metrics = calculateFinancialMetrics(Number(input.total_revenues || 0), Number(input.total_expenses || 0), Number(reqObj.requested_amount), Number(reqObj.repayment_months), Number(input.assumed_annual_rate || DEFAULT_ANNUAL_RATE_PERCENT), Number(input.existing_obligations || 0));
            const existing = store.financial_analyses.find(a => a.funding_request_id === reqObj.id);
            const record = {
                id: existing ? existing.id : nextId(store.financial_analyses),
                funding_request_id: reqObj.id,
                analyst_id: user.id,
                ...metrics,
                repayment_capacity_score: input.repayment_capacity_score !== '' ? Number(input.repayment_capacity_score) : metrics.repayment_capacity_score,
                repayment_capacity_level: input.repayment_capacity_level || metrics.repayment_capacity_level,
                risk_level: input.risk_level || metrics.risk_level,
                recommendation: input.recommendation || metrics.suggested_recommendation,
                analyst_notes: String(input.analyst_notes || ''),
                visible_to_owner: input.visible_to_owner ? 1 : 0,
                analysis_date: input.analysis_date || new Date().toISOString().slice(0, 10),
            };
            if (existing) Object.assign(existing, record);
            else store.financial_analyses.push(record);
            if (['pending', 'under_study'].includes(reqObj.status)) reqObj.status = 'analyzed';
            if (!reqObj.assigned_analyst_id) reqObj.assigned_analyst_id = user.id;
            logActivity(store, user.id, 'حفظ_تحليل_مالي', 'financial_analyses', record.id, `تحليل الطلب ${reqObj.request_code}`);
            if (record.visible_to_owner) addNotification(store, reqObj.user_id, `اكتمال التحليل المالي للطلب ${reqObj.request_code}`, 'يمكنك الآن مراجعة ملخص التحليل المالي المصرح به لطلبك.', 'requests.php');
            notifyRole(store, 'entity_rep', `تحليل مالي جاهز للطلب ${reqObj.request_code}`, 'أنهى المحلل المالي دراسة الطلب وهو جاهز لمراجعة القرار.', `decisions.php?request_id=${reqObj.id}`, reqObj.financing_entity_id);
            saveStore(store);
            return sendJson(res, { success: true, message: 'تم حفظ نتيجة التحليل المالي وتحديث حالة الطلب بنجاح.', id: record.id, metrics });
        }

        if (pathname === '/api/decisions.php') {
            const authReqs = getAuthorizedRequests(store, user);
            if (method === 'GET') {
                const decisions = store.financing_decisions.filter(d => {
                    const fr = store.funding_requests.find(r => r.id === d.funding_request_id);
                    if (!fr) return false;
                    if (user.role === 'admin') return true;
                    if (user.role === 'project_owner') return fr.user_id === user.id;
                    if (user.role === 'analyst') return fr.assigned_analyst_id === user.id || fr.assigned_analyst_id === null;
                    if (user.role === 'entity_rep') return d.financing_entity_id === user.financing_entity_id;
                    return false;
                }).reverse().map(d => {
                    const fr = enrichRequest(store, store.funding_requests.find(r => r.id === d.funding_request_id));
                    const rep = store.users.find(u => u.id === d.entity_rep_id) || {};
                    return { ...d, request_code: fr.request_code, requested_amount: fr.requested_amount, repayment_months: fr.repayment_months, project_name: fr.project_name, entity_name: fr.entity_name, owner_name: fr.owner_name, rep_name: rep.full_name || '' };
                });
                const ready_requests = ['admin', 'entity_rep'].includes(user.role)
                    ? authReqs.filter(r => r.status !== 'cancelled').reverse().map(r => {
                        const er = enrichRequest(store, r);
                        const fa = store.financial_analyses.find(a => a.funding_request_id === r.id);
                        if (fa) { er.recommendation = fa.recommendation; er.risk_level = fa.risk_level; er.repayment_capacity_score = fa.repayment_capacity_score; er.expected_monthly_installment = fa.expected_monthly_installment; }
                        return er;
                    })
                    : [];
                return sendJson(res, { success: true, decisions, ready_requests });
            }
            if (!['admin', 'entity_rep'].includes(user.role)) return sendJson(res, { success: false, message: 'إصدار القرارات مقتصر على ممثل جهة التمويل أو المدير.' }, 403);
            const reqObj = authReqs.find(r => r.id === Number(input.funding_request_id));
            if (!reqObj) return sendJson(res, { success: false, message: 'طلب التمويل غير موجود أو غير تابع لجهتك.' }, 404);
            if (reqObj.status === 'cancelled') return sendJson(res, { success: false, message: 'لا يمكن إصدار قرار تمويل على طلب ملغى.' }, 422);
            const decision = String(input.decision || '');
            if (!DECISION_LABELS[decision]) return sendJson(res, { success: false, message: 'نوع القرار غير صالح.' }, 422);
            const approvedAmount = decision === 'rejected' ? 0 : Number(input.approved_amount || 0);
            const approvedMonths = decision === 'rejected' ? 0 : Number(input.approved_months || 0);
            const annualRate = decision === 'rejected' ? 0 : Number(input.annual_rate_percent || 0);
            if (decision !== 'rejected') {
                if (approvedAmount <= 0 || approvedAmount > 1000000000) return sendJson(res, { success: false, message: 'مبلغ التمويل المعتمد غير صالح.' }, 422);
                if (approvedMonths < 1 || approvedMonths > 360) return sendJson(res, { success: false, message: 'مدة السداد المعتمدة يجب أن تكون بين 1 و 360 شهرًا.' }, 422);
                if (annualRate < 0 || annualRate > 100) return sendJson(res, { success: false, message: 'معدل العائد السنوي يجب أن يكون بين 0% و 100%.' }, 422);
            }
            const existing = store.financing_decisions.find(d => d.funding_request_id === reqObj.id);
            const hasPaid = store.loan_repayments.some(lr => lr.funding_request_id === reqObj.id && (Number(lr.paid_amount) > 0 || ['paid', 'partial'].includes(lr.status)));
            if (existing && hasPaid && (decision === 'rejected' || Number(existing.approved_amount) !== approvedAmount || Number(existing.approved_months) !== approvedMonths || Number(existing.annual_rate_percent) !== annualRate)) {
                return sendJson(res, { success: false, message: 'لا يمكن تعديل الشروط المالية أو إلغاء القرار بعد بدء سداد الأقساط الفعلية.' }, 409);
            }
            const rec = {
                id: existing ? existing.id : nextId(store.financing_decisions),
                funding_request_id: reqObj.id,
                entity_rep_id: user.id,
                financing_entity_id: reqObj.financing_entity_id,
                decision,
                approved_amount: approvedAmount,
                approved_months: approvedMonths,
                annual_rate_percent: annualRate,
                decision_date: input.decision_date || new Date().toISOString().slice(0, 10),
                decision_notes: String(input.decision_notes || ''),
                conditions_text: input.conditions_text || null,
            };
            if (existing) Object.assign(existing, rec);
            else store.financing_decisions.push(rec);
            reqObj.status = decision;
            if (decision === 'approved') {
                const proj = store.projects.find(p => p.id === reqObj.project_id);
                if (proj) proj.status = 'funded';
            } else if (decision === 'rejected') {
                const proj = store.projects.find(p => p.id === reqObj.project_id);
                if (proj && proj.status === 'funded' && !store.funding_requests.some(r => r.project_id === proj.id && r.id !== reqObj.id && r.status === 'approved')) {
                    proj.status = 'active';
                }
                if (!hasPaid) store.loan_repayments = store.loan_repayments.filter(lr => lr.funding_request_id !== reqObj.id);
            }
            if (['approved', 'conditional'].includes(decision) && !hasPaid) {
                store.loan_repayments = store.loan_repayments.filter(lr => lr.funding_request_id !== reqObj.id);
                generateRepaymentInstallments(store, reqObj, rec, user.id);
            }
            logActivity(store, user.id, 'إصدار_قرار_تمويل', 'financing_decisions', rec.id, `قرار ${decision} للطلب ${reqObj.request_code}`);
            addNotification(store, reqObj.user_id, `صدر قرار التمويل للطلب ${reqObj.request_code}`, `القرار الصادر من جهة التمويل: ${DECISION_LABELS[decision] || decision}.`, 'decisions.php');
            saveStore(store);
            return sendJson(res, { success: true, message: 'تم تسجيل قرار التمويل الرسمي وتحديث حالة الطلب بنجاح.', id: rec.id });
        }

        if (pathname === '/api/reports.php') {
            const rawType = String(parsed.query.type || 'projects');
            const type = ['projects', 'requests', 'analyses', 'decisions'].includes(rawType) ? rawType : 'decisions';
            const from = parsed.query.date_from || '';
            const to = parsed.query.date_to || '';
            const sector = parsed.query.sector || '';
            const statusFilter = parsed.query.status || '';
            const entityFilter = Number(parsed.query.entity_id || 0);
            let title = '', headers = [], rows = [];

            if (type === 'projects') {
                title = 'تقرير المشروعات الصغيرة والوضع المالي';
                headers = ['م', 'اسم المشروع', 'صاحب المشروع', 'القطاع', 'الموقع', 'رأس المال', 'الإيرادات الشهرية', 'التكاليف الشهرية', 'صافي الربح', 'العاملين', 'الحالة'];
                rows = store.projects.filter(p => canAccessProject(store, p.id, user))
                    .filter(p => (!sector || p.sector === sector) && (!statusFilter || p.status === statusFilter) && (!from || p.established_date >= from) && (!to || p.established_date <= to))
                    .reverse().map(p => {
                        const owner = store.users.find(u => u.id === p.user_id) || {};
                        return [p.id, p.name, owner.full_name || '', p.sector, p.location, Number(p.capital).toFixed(2), Number(p.revenues).toFixed(2), Number(p.costs).toFixed(2), Number(p.net_profit).toFixed(2), p.employees_count, PROJECT_STATUSES[p.status] || p.status];
                    });
            } else if (type === 'requests') {
                title = 'تقرير طلبات التمويل';
                headers = ['رقم الطلب', 'المشروع', 'صاحب المشروع', 'جهة التمويل', 'المبلغ المطلوب', 'المدة (شهر)', 'تاريخ التقديم', 'المحلل', 'الحالة'];
                rows = getAuthorizedRequests(store, user)
                    .filter(r => (!statusFilter || r.status === statusFilter) && (!entityFilter || r.financing_entity_id === entityFilter) && (!from || r.request_date >= from) && (!to || r.request_date <= to))
                    .reverse().map(r => {
                        const er = enrichRequest(store, r);
                        return [er.request_code, er.project_name, er.owner_name, er.entity_name, Number(er.requested_amount).toFixed(2), er.repayment_months, er.request_date, er.analyst_name || 'غير مسند', REQUEST_STATUSES[er.status] || er.status];
                    });
            } else if (type === 'analyses') {
                title = 'تقرير التحليل المالي والمخاطر (مؤشرات استرشادية)';
                headers = ['رقم الطلب', 'المشروع', 'الإيرادات', 'المصروفات', 'صافي الربح', 'هامش الربح %', 'القسط المتوقع', 'نسبة الالتزامات %', 'المخاطر', 'التوصية', 'التاريخ'];
                rows = store.financial_analyses.filter(fa => {
                    const fr = store.funding_requests.find(r => r.id === fa.funding_request_id);
                    if (!fr) return false;
                    if (user.role === 'project_owner' && (fr.user_id !== user.id || Number(fa.visible_to_owner) !== 1)) return false;
                    if (user.role === 'entity_rep' && fr.financing_entity_id !== user.financing_entity_id) return false;
                    if (user.role === 'analyst' && fr.assigned_analyst_id !== user.id && fr.assigned_analyst_id !== null && fa.analyst_id !== user.id) return false;
                    return (!from || fa.analysis_date >= from) && (!to || fa.analysis_date <= to);
                }).reverse().map(fa => {
                    const er = enrichRequest(store, store.funding_requests.find(r => r.id === fa.funding_request_id));
                    return [er.request_code, er.project_name, Number(fa.total_revenues).toFixed(2), Number(fa.total_expenses).toFixed(2), Number(fa.net_profit).toFixed(2), fa.profit_margin + '%', Number(fa.expected_monthly_installment).toFixed(2), fa.debt_to_income_ratio + '%', RISK_LABELS[fa.risk_level] || fa.risk_level, RECOMMENDATION_LABELS[fa.recommendation] || fa.recommendation, fa.analysis_date];
                });
            } else {
                title = 'تقرير قرارات التمويل الرسمية';
                headers = ['رقم الطلب', 'المشروع', 'جهة التمويل', 'القرار', 'المبلغ المعتمد', 'المدة المعتمدة', 'العائد السنوي %', 'ممثل الجهة', 'تاريخ القرار'];
                rows = store.financing_decisions.filter(d => {
                    const fr = store.funding_requests.find(r => r.id === d.funding_request_id);
                    if (!fr) return false;
                    if (user.role === 'project_owner' && fr.user_id !== user.id) return false;
                    if (user.role === 'analyst' && fr.assigned_analyst_id !== user.id && fr.assigned_analyst_id !== null) return false;
                    if (user.role === 'entity_rep' && d.financing_entity_id !== user.financing_entity_id) return false;
                    return (!statusFilter || d.decision === statusFilter) && (!entityFilter || d.financing_entity_id === entityFilter) && (!from || d.decision_date >= from) && (!to || d.decision_date <= to);
                }).reverse().map(d => {
                    const er = enrichRequest(store, store.funding_requests.find(r => r.id === d.funding_request_id));
                    const rep = store.users.find(u => u.id === d.entity_rep_id) || {};
                    return [er.request_code, er.project_name, er.entity_name, DECISION_LABELS[d.decision] || d.decision, Number(d.approved_amount).toFixed(2), d.approved_months, d.annual_rate_percent + '%', rep.full_name || '', d.decision_date];
                });
            }

            if (parsed.query.export === 'excel') {
                const xmlHead = '<?xml version="1.0" encoding="UTF-8"?>\n<?mso-application progid="Excel.Sheet"?>\n<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Styles><Style ss:ID="Header"><Font ss:Bold="1" ss:Color="#FFFFFF" ss:Size="11"/><Interior ss:Color="#0F213B" ss:Pattern="Solid"/><Alignment ss:Horizontal="Right" ss:Vertical="Center"/></Style><Style ss:ID="Cell"><Alignment ss:Horizontal="Right" ss:Vertical="Center"/></Style></Styles><Worksheet ss:Name="Report" ss:RightToLeft="1"><Table>';
                const hRow = '<Row>' + headers.map(h => `<Cell ss:StyleID="Header"><Data ss:Type="String">${esc(h)}</Data></Cell>`).join('') + '</Row>';
                const dRows = rows.map(r => '<Row>' + r.map(c => `<Cell ss:StyleID="Cell"><Data ss:Type="String">${esc(c)}</Data></Cell>`).join('') + '</Row>').join('');
                res.writeHead(200, {
                    'Content-Type': 'application/vnd.ms-excel; charset=UTF-8',
                    'Content-Disposition': `attachment; filename="report_${type}.xls"`,
                });
                res.end(xmlHead + hRow + dRows + '</Table></Worksheet></Workbook>');
                return;
            }

            if (parsed.query.export === 'csv') {
                const csvLines = [headers, ...rows].map(r => r.map(c => `"${sanitizeCsvCell(c).replace(/"/g, '""')}"`).join(','));
                res.writeHead(200, {
                    ...SECURITY_HEADERS,
                    'Content-Type': 'text/csv; charset=UTF-8',
                    'Content-Disposition': `attachment; filename="report_${type}.csv"`,
                });
                res.end('\uFEFF' + csvLines.join('\r\n'));
                return;
            }
            return sendJson(res, { success: true, title, type, headers, rows, count: rows.length });
        }

        if (pathname === '/api/revenues.php') {
            if (!['admin', 'project_owner', 'analyst'].includes(user.role)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
            if (method === 'GET') {
                const revs = store.revenues.filter(r => canAccessProject(store, r.project_id, user)).reverse().map(r => {
                    const p = store.projects.find(x => x.id === r.project_id) || {};
                    const u = store.users.find(x => x.id === r.recorded_by) || {};
                    return { ...r, project_name: p.name || '', project_owner_id: p.user_id, recorded_by_name: u.full_name || '' };
                });
                const projects = store.projects.filter(p => canAccessProject(store, p.id, user)).map(p => ({ id: p.id, name: p.name }));
                return sendJson(res, { success: true, revenues: revs, projects });
            }
            if (!['admin', 'project_owner'].includes(user.role)) return sendJson(res, { success: false, message: 'تسجيل وتعديل الإيرادات متاح لصاحب المشروع أو المدير فقط.' }, 403);
            if (method === 'POST') {
                const projectId = Number(input.project_id || 0);
                if (user.role === 'project_owner' && !canAccessProject(store, projectId, user)) return sendJson(res, { success: false, message: 'غير مصرح لك بهذا المشروع.' }, 403);
                const newR = { id: nextId(store.revenues), project_id: projectId, recorded_by: user.id, revenue_source: String(input.revenue_source || ''), amount: Number(input.amount || 0), revenue_date: String(input.revenue_date || ''), description: input.description || null };
                store.revenues.push(newR);
                logActivity(store, user.id, 'تسجيل_إيراد', 'revenues', newR.id, `إيراد ${newR.revenue_source} بقيمة ${newR.amount}`);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تسجيل الإيراد بنجاح.', id: newR.id }, 201);
            }
            if (method === 'PUT') {
                const id = Number(input.id || 0);
                const rv = store.revenues.find(r => r.id === id);
                if (!rv) return sendJson(res, { success: false, message: 'الإيراد غير موجود.' }, 404);
                if (user.role === 'project_owner' && !canAccessProject(store, rv.project_id, user)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                const newProjId = Number(input.project_id || rv.project_id);
                if (user.role === 'project_owner' && !canAccessProject(store, newProjId, user)) return sendJson(res, { success: false, message: 'غير مصرح لك بربط الإيراد بمشروع لا تملكه.' }, 403);
                rv.project_id = newProjId;
                rv.revenue_source = String(input.revenue_source || rv.revenue_source);
                rv.amount = Number(input.amount || rv.amount);
                rv.revenue_date = String(input.revenue_date || rv.revenue_date);
                rv.description = input.description || null;
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تحديث الإيراد بنجاح.' });
            }
            if (method === 'DELETE') {
                const id = Number(input.id || parsed.query.id || 0);
                const rv = store.revenues.find(r => r.id === id);
                if (!rv) return sendJson(res, { success: false, message: 'الإيراد غير موجود.' }, 404);
                if (user.role === 'project_owner' && !canAccessProject(store, rv.project_id, user)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                store.revenues = store.revenues.filter(r => r.id !== id);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حذف الإيراد بنجاح.' });
            }
        }

        if (pathname === '/api/contact.php') {
            if (user.role !== 'admin') return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
            if (method === 'GET') return sendJson(res, { success: true, messages: [...store.contact_messages].reverse() });
            if (method === 'PUT') {
                const m = store.contact_messages.find(x => x.id === Number(input.id));
                if (m) m.is_read = 1;
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تحديد الرسالة كمقروءة.' });
            }
            if (method === 'DELETE') {
                const id = Number(input.id || parsed.query.id || 0);
                store.contact_messages = store.contact_messages.filter(x => x.id !== id);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حذف الرسالة بنجاح.' });
            }
        }

        if (pathname === '/api/activity_logs.php') {
            if (user.role !== 'admin') return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
            const logs = [...store.activity_logs].reverse().slice(0, 100).map(l => {
                const u = l.user_id ? store.users.find(x => x.id === l.user_id) : null;
                return { ...l, user_name: u ? u.full_name : 'النظام', user_role: u ? u.role : null };
            });
            return sendJson(res, { success: true, logs });
        }

        if (pathname === '/api/profile.php') {
            const dbUser = store.users.find(u => u.id === user.id);
            if (method === 'GET') {
                const ent = dbUser.financing_entity_id ? store.financing_entities.find(e => e.id === dbUser.financing_entity_id) : null;
                return sendJson(res, { success: true, profile: { id: dbUser.id, full_name: dbUser.full_name, email: dbUser.email, phone: dbUser.phone, role: dbUser.role, job_title: dbUser.job_title, national_id: dbUser.national_id, city: dbUser.city, created_at: dbUser.created_at, financing_entity_name: ent ? ent.name : null } });
            }
            if (method === 'PUT') {
                if (input.action === 'change_password') {
                    const curr = String(input.current_password || '');
                    const nw = String(input.new_password || '');
                    if (!verifyPassword(curr, dbUser.password_hash)) return sendJson(res, { success: false, message: 'كلمة المرور الحالية غير صحيحة.' }, 422);
                    const pwErr = validateStrongPassword(nw);
                    if (pwErr) return sendJson(res, { success: false, message: pwErr }, 422);
                    if (nw !== String(input.confirm_password || '')) return sendJson(res, { success: false, message: 'كلمتا المرور الجديدتان غير متطابقتين.' }, 422);
                    dbUser.password_hash = hashPassword(nw);
                    rotateSession(req, res, session, user.id);
                    logActivity(store, user.id, 'تغيير_كلمة_المرور', 'users', user.id, 'تحديث كلمة المرور');
                    saveStore(store);
                    return sendJson(res, { success: true, message: 'تم تغيير كلمة المرور بنجاح.', csrf_token: session.data.csrf });
                }
                if (!input.full_name || !input.phone) return sendJson(res, { success: false, message: 'الاسم الكامل ورقم الهاتف مطلوبان.' }, 422);
                dbUser.full_name = String(input.full_name).trim();
                dbUser.phone = String(input.phone).trim();
                dbUser.city = input.city || null;
                dbUser.job_title = input.job_title || null;
                dbUser.national_id = input.national_id || null;
                logActivity(store, user.id, 'تحديث_الملف_الشخصي', 'users', user.id, 'تحديث بيانات الملف الشخصي');
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تحديث بيانات الملف الشخصي بنجاح.' });
            }
        }

        if (pathname === '/api/notifications.php') {
            if (method === 'GET') {
                const mine = store.notifications.filter(n => n.user_id === user.id);
                return sendJson(res, {
                    success: true,
                    notifications: [...mine].reverse().slice(0, 20),
                    unread_count: mine.filter(n => Number(n.is_read) === 0).length,
                });
            }
            if (method === 'PUT') {
                if (input.mark_all) {
                    store.notifications.filter(n => n.user_id === user.id).forEach(n => { n.is_read = 1; });
                    saveStore(store);
                    return sendJson(res, { success: true, message: 'تم تحديد جميع الإشعارات كمقروءة.' });
                }
                const n = store.notifications.find(x => x.id === Number(input.id) && x.user_id === user.id);
                if (n) n.is_read = 1;
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم التحديث.' });
            }
        }

        if (pathname === '/api/attachments.php') {
            const uploadDir = path.join(UPLOAD_ROOT, 'requests');
            if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
            const authReqs = getAuthorizedRequests(store, user);

            if (method === 'GET') {
                if (parsed.query.download) {
                    const att = store.request_attachments.find(a => a.id === Number(parsed.query.download));
                    if (!att || !authReqs.some(r => r.id === att.funding_request_id)) {
                        res.writeHead(403, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
                        return res.end('غير مصرح بالوصول لهذا الملف.');
                    }
                    const filePath = path.join(uploadDir, path.basename(att.stored_name));
                    if (!fs.existsSync(filePath)) {
                        res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
                        return res.end('الملف غير موجود.');
                    }
                    res.writeHead(200, {
                        'X-Content-Type-Options': 'nosniff',
                        'Content-Security-Policy': "default-src 'none'; sandbox",
                        'Cache-Control': 'private, no-store',
                        'Content-Type': att.mime_type,
                        'Content-Disposition': `attachment; filename="${encodeURIComponent(att.original_name)}"`,
                    });
                    return fs.createReadStream(filePath).pipe(res);
                }
                const reqId = Number(parsed.query.request_id || 0);
                if (!reqId || !authReqs.some(r => r.id === reqId)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                const list = store.request_attachments.filter(a => a.funding_request_id === reqId).reverse().map(a => {
                    const u = store.users.find(x => x.id === a.uploaded_by) || {};
                    return { ...a, uploaded_by_name: u.full_name || '' };
                });
                return sendJson(res, { success: true, attachments: list });
            }

            if (method === 'POST') {
                if (!['admin', 'project_owner', 'analyst'].includes(user.role)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                const reqObj = authReqs.find(r => r.id === Number(input.funding_request_id));
                if (!reqObj) return sendJson(res, { success: false, message: 'طلب التمويل غير موجود أو غير مصرح.' }, 403);
                const title = String(input.title || '').trim();
                const originalName = String(input.file_name || '').trim();
                let b64 = String(input.content_base64 || '');
                if (!title || !originalName || !b64) return sendJson(res, { success: false, message: 'يرجى إدخال عنوان المستند واختيار الملف.' }, 422);
                if (b64.includes(',')) b64 = b64.split(',', 2)[1];
                const buf = Buffer.from(b64, 'base64');
                if (!buf.length || buf.length > 5 * 1024 * 1024) return sendJson(res, { success: false, message: 'حجم الملف غير صالح أو يتجاوز 5 ميجابايت.' }, 422);
                const ext = path.extname(originalName).replace('.', '').toLowerCase();
                const verifiedMime = validateUploadBuffer(buf, ext);
                if (!verifiedMime) return sendJson(res, { success: false, message: 'محتوى الملف لا يطابق الأنواع المسموحة فقط: PDF, PNG, JPG, WEBP.' }, 422);
                const storedName = `req_${reqObj.id}_${crypto.randomBytes(6).toString('hex')}.${ext}`;
                fs.writeFileSync(path.join(uploadDir, storedName), buf);
                const att = { id: nextId(store.request_attachments), funding_request_id: reqObj.id, uploaded_by: user.id, title, original_name: originalName, stored_name: storedName, mime_type: verifiedMime, file_size: buf.length, created_at: new Date().toISOString().slice(0, 19).replace('T', ' ') };
                store.request_attachments.push(att);
                logActivity(store, user.id, 'رفع_مستند', 'request_attachments', att.id, `رفع مستند ${title}`);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم رفع المستند وإرفاقه بالطلب بنجاح.', id: att.id }, 201);
            }

            if (method === 'DELETE') {
                const id = Number(input.id || parsed.query.id || 0);
                const att = store.request_attachments.find(a => a.id === id);
                if (!att) return sendJson(res, { success: false, message: 'المرفق غير موجود.' }, 404);
                if (user.role !== 'admin' && att.uploaded_by !== user.id) return sendJson(res, { success: false, message: 'غير مصرح بحذف هذا المرفق.' }, 403);
                const filePath = path.join(uploadDir, path.basename(att.stored_name));
                if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
                store.request_attachments = store.request_attachments.filter(a => a.id !== id);
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حذف المرفق بنجاح.' });
            }
        }

        if (pathname === '/api/kyc.php') {
            const kycDir = path.join(UPLOAD_ROOT, 'kyc');
            const kybDir = path.join(UPLOAD_ROOT, 'kyb');
            if (!fs.existsSync(kycDir)) fs.mkdirSync(kycDir, { recursive: true });
            if (!fs.existsSync(kybDir)) fs.mkdirSync(kybDir, { recursive: true });

            const saveCompFile = (b64, origName, dir, prefix) => {
                if (!b64 || !origName) return null;
                const cleanB64 = b64.includes(',') ? b64.split(',', 2)[1] : b64;
                const buf = Buffer.from(cleanB64, 'base64');
                if (!buf.length || buf.length > 5 * 1024 * 1024) throw new Error('حجم الملف غير صالح أو يتجاوز 5 ميجابايت.');
                const ext = path.extname(origName).replace('.', '').toLowerCase();
                if (!validateUploadBuffer(buf, ext)) throw new Error('محتوى الملف لا يطابق الأنواع المسموحة (PDF, PNG, JPG, WEBP).');
                const stored = `${prefix}_${crypto.randomBytes(6).toString('hex')}.${ext}`;
                fs.writeFileSync(path.join(dir, stored), buf);
                return stored;
            };

            if (method === 'GET') {
                if (parsed.query.download && parsed.query.id) {
                    const docType = String(parsed.query.download);
                    const recId = Number(parsed.query.id);
                    const kycCols = { id_front: 'id_front_file', id_back: 'id_back_file' };
                    const kybCols = { cr_doc: 'cr_document_file', tax_doc: 'tax_document_file', tax_return: 'tax_return_file', income_proof: 'monthly_income_proof_file', capital_proof: 'capital_proof_file', license_doc: 'license_document_file', guarantee_doc: 'guarantee_document_file' };
                    let filePath = null;
                    if (kycCols[docType]) {
                        const rec = store.customer_kyc.find(k => k.id === recId);
                        if (!rec || !rec[kycCols[docType]]) { res.writeHead(404); return res.end('Not found'); }
                        if (!canAccessKycUser(store, rec.user_id, user)) { res.writeHead(403); return res.end('Forbidden'); }
                        filePath = path.join(kycDir, path.basename(rec[kycCols[docType]]));
                    } else if (kybCols[docType]) {
                        const rec = store.project_legal_docs.find(d => d.id === recId);
                        if (!rec || !rec[kybCols[docType]]) { res.writeHead(404); return res.end('Not found'); }
                        if (!canAccessProject(store, rec.project_id, user)) { res.writeHead(403); return res.end('Forbidden'); }
                        filePath = path.join(kybDir, path.basename(rec[kybCols[docType]]));
                    } else {
                        res.writeHead(400); return res.end('Bad request');
                    }
                    if (!fs.existsSync(filePath)) { res.writeHead(404); return res.end('Not found'); }
                    logActivity(store, user.id, 'عرض_مستند_قانوني', 'compliance', recId, `تنزيل ${docType}`);
                    saveStore(store);
                    const ext = path.extname(filePath).toLowerCase().replace('.', '');
                    const mimes = { pdf: 'application/pdf', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp' };
                    res.writeHead(200, {
                        'X-Content-Type-Options': 'nosniff',
                        'Content-Security-Policy': "default-src 'none'; sandbox",
                        'Cache-Control': 'private, no-store',
                        'Content-Type': mimes[ext] || 'application/octet-stream',
                        'Content-Disposition': `attachment; filename="${path.basename(filePath)}"`,
                    });
                    return fs.createReadStream(filePath).pipe(res);
                }

                const kycList = store.customer_kyc.filter(k => {
                    if (user.role === 'admin') return true;
                    if (user.role === 'project_owner') return k.user_id === user.id;
                    if (user.role === 'analyst') return store.funding_requests.some(fr => fr.user_id === k.user_id && (fr.assigned_analyst_id === user.id || fr.assigned_analyst_id === null));
                    if (user.role === 'entity_rep') return store.funding_requests.some(fr => fr.user_id === k.user_id && fr.financing_entity_id === user.financing_entity_id);
                    return false;
                }).reverse().map(k => {
                    const u = store.users.find(x => x.id === k.user_id) || {};
                    const isOwn = k.user_id === user.id;
                    return {
                        ...k,
                        full_name: u.full_name || '', email: u.email || '', phone: u.phone || '', city: u.city || '',
                        iban_masked: maskSensitive(k.iban),
                        account_masked: maskSensitive(k.account_number),
                        national_id_masked: maskSensitive(u.national_id),
                        iban: (isOwn || user.role === 'admin') ? k.iban : maskSensitive(k.iban),
                        account_number: (isOwn || user.role === 'admin') ? k.account_number : maskSensitive(k.account_number),
                    };
                });

                const legalDocs = store.project_legal_docs.filter(d => canAccessProject(store, d.project_id, user)).reverse().map(d => {
                    const p = store.projects.find(x => x.id === d.project_id) || {};
                    const u = store.users.find(x => x.id === p.user_id) || {};
                    return { ...d, project_name: p.name || '', owner_id: p.user_id, owner_name: u.full_name || '' };
                });

                const projects = user.role === 'project_owner'
                    ? store.projects.filter(p => p.user_id === user.id).map(p => ({ id: p.id, name: p.name }))
                    : (user.role === 'admin' ? store.projects.map(p => ({ id: p.id, name: p.name })) : []);

                return sendJson(res, { success: true, kyc_list: kycList, legal_docs: legalDocs, projects });
            }

            if (method === 'POST' && input.action === 'save_kyc') {
                if (!['admin', 'project_owner'].includes(user.role)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                if (!input.full_address || !input.bank_name || !input.bank_account_holder || !input.iban) return sendJson(res, { success: false, message: 'يرجى استيفاء العنوان والبنك وصاحب الحساب ورقم IBAN.' }, 422);
                if (!input.legal_consent) return sendJson(res, { success: false, message: 'يجب الموافقة على الإقرار القانوني.' }, 422);
                const targetUid = user.role === 'admin' && input.user_id ? Number(input.user_id) : user.id;
                let frontFile = null, backFile = null;
                try {
                    frontFile = saveCompFile(input.id_front_base64, input.id_front_name, kycDir, `id_front_${targetUid}`);
                    backFile = saveCompFile(input.id_back_base64, input.id_back_name, kycDir, `id_back_${targetUid}`);
                } catch (e) { return sendJson(res, { success: false, message: e.message }, 422); }
                const existing = store.customer_kyc.find(k => k.user_id === targetUid);
                const nowStr = new Date().toISOString().slice(0, 19).replace('T', ' ');
                const recData = {
                    user_id: targetUid, national_id_expiry: input.national_id_expiry || null,
                    full_address: String(input.full_address).trim(), bank_name: String(input.bank_name).trim(),
                    bank_account_holder: String(input.bank_account_holder).trim(),
                    iban: String(input.iban).replace(/\s+/g, '').toUpperCase(),
                    account_number: input.account_number || null,
                    id_front_file: frontFile || (existing ? existing.id_front_file : null),
                    id_back_file: backFile || (existing ? existing.id_back_file : null),
                    legal_consent: 1, consent_at: nowStr, consent_ip: '127.0.0.1', verification_status: 'pending',
                };
                if (existing) Object.assign(existing, recData);
                else store.customer_kyc.push({ id: nextId(store.customer_kyc), ...recData, reviewer_notes: null, reviewed_by: null });
                logActivity(store, user.id, 'تحديث_ملف_KYC', 'customer_kyc', targetUid, 'تحديث بيانات الهوية والبنك');
                notifyRole(store, 'admin', 'ملف تحقق عميل (KYC) بانتظار المراجعة', `قام ${user.full_name} بتحديث بيانات الهوية والحساب البنكي.`, 'kyc.php');
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حفظ بيانات التحقق والبيانات البنكية والموافقة القانونية بنجاح.' });
            }

            if (method === 'POST' && input.action === 'save_legal') {
                if (!['admin', 'project_owner'].includes(user.role)) return sendJson(res, { success: false, message: 'غير مصرح.' }, 403);
                const pid = Number(input.project_id || 0);
                if (!pid || (user.role === 'project_owner' && !canAccessProject(store, pid, user))) return sendJson(res, { success: false, message: 'غير مصرح بهذا المشروع.' }, 403);
                if (!input.legal_form || !input.commercial_register_no || !input.tax_card_no) return sendJson(res, { success: false, message: 'يرجى إدخال الشكل القانوني والسجل التجاري والبطاقة الضريبية.' }, 422);
                let crFile = null, taxFile = null, taxRetFile = null, incomeFile = null, capitalFile = null, licFile = null, guarFile = null;
                try {
                    crFile = saveCompFile(input.cr_base64, input.cr_name, kybDir, `cr_${pid}`);
                    taxFile = saveCompFile(input.tax_base64, input.tax_name, kybDir, `tax_${pid}`);
                    taxRetFile = saveCompFile(input.tax_return_base64, input.tax_return_name, kybDir, `taxret_${pid}`);
                    incomeFile = saveCompFile(input.income_base64, input.income_name, kybDir, `income_${pid}`);
                    capitalFile = saveCompFile(input.capital_base64, input.capital_name, kybDir, `capital_${pid}`);
                    licFile = saveCompFile(input.license_base64, input.license_name, kybDir, `lic_${pid}`);
                    guarFile = saveCompFile(input.guarantee_base64, input.guarantee_name, kybDir, `guar_${pid}`);
                } catch (e) { return sendJson(res, { success: false, message: e.message }, 422); }
                const existing = store.project_legal_docs.find(d => d.project_id === pid);
                const finalCr = crFile || (existing ? existing.cr_document_file : null);
                const finalTax = taxFile || (existing ? existing.tax_document_file : null);
                const finalIncome = incomeFile || (existing ? existing.monthly_income_proof_file : null);
                const finalCapital = capitalFile || (existing ? existing.capital_proof_file : null);
                const missProofs = [];
                if (!finalCr) missProofs.push('صورة السجل التجاري');
                if (!finalTax) missProofs.push('صورة البطاقة/السجل الضريبي');
                if (!finalIncome) missProofs.push('مستند إثبات الدخل الشهري');
                if (!finalCapital) missProofs.push('مستند إثبات رأس المال');
                if (missProofs.length) return sendJson(res, { success: false, message: 'لضمان السداد، يجب إرفاق المستندات الإلزامية التالية: ' + missProofs.join('، ') + '.' }, 422);
                const docData = {
                    project_id: pid, legal_form: input.legal_form, commercial_register_no: input.commercial_register_no,
                    commercial_register_expiry: input.commercial_register_expiry || null, tax_card_no: input.tax_card_no,
                    license_no: input.license_no || null, premise_type: input.premise_type === 'owned' ? 'owned' : 'leased',
                    guarantee_type: input.guarantee_type || 'كشف حساب بنكي وتدفقات نقدية',
                    guarantee_details: input.guarantee_details || null,
                    cr_document_file: finalCr,
                    tax_document_file: finalTax,
                    tax_return_file: taxRetFile || (existing ? existing.tax_return_file : null),
                    monthly_income_proof_file: finalIncome,
                    capital_proof_file: finalCapital,
                    license_document_file: licFile || (existing ? existing.license_document_file : null),
                    guarantee_document_file: guarFile || (existing ? existing.guarantee_document_file : null),
                    verification_status: 'pending',
                };
                if (existing) Object.assign(existing, docData);
                else store.project_legal_docs.push({ id: nextId(store.project_legal_docs), ...docData, reviewer_notes: null, reviewed_by: null });
                logActivity(store, user.id, 'تحديث_مستندات_KYB', 'project_legal_docs', pid, 'تحديث المستندات القانونية للمشروع');
                notifyRole(store, 'admin', 'مستندات قانونية لمشروع (KYB) بانتظار المراجعة', `تم تحديث المستندات القانونية للمشروع #${pid}.`, 'kyc.php');
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم حفظ المستندات القانونية للمشروع بنجاح.' });
            }

            if (method === 'PUT' && ['review_kyc', 'review_legal'].includes(input.action)) {
                if (!['admin', 'analyst'].includes(user.role)) return sendJson(res, { success: false, message: 'غير مصرح بالمراجعة.' }, 403);
                const status = KYC_STATUS_LABELS[input.verification_status] ? input.verification_status : null;
                if (!status) return sendJson(res, { success: false, message: 'حالة غير صالحة.' }, 422);
                if (input.action === 'review_kyc') {
                    const rec = store.customer_kyc.find(k => k.id === Number(input.id));
                    if (!rec) return sendJson(res, { success: false, message: 'السجل غير موجود.' }, 404);
                    if (!canAccessKycUser(store, rec.user_id, user)) return sendJson(res, { success: false, message: 'غير مصرح لك بمراجعة ملف عميل خارج نطاق صلاحياتك.' }, 403);
                    rec.verification_status = status;
                    rec.reviewer_notes = input.reviewer_notes || null;
                    rec.reviewed_by = user.id;
                    addNotification(store, rec.user_id, 'تحديث حالة التحقق الشخصي والبنكي (KYC)', `حالة ملفك الآن: ${KYC_STATUS_LABELS[status]}.`, 'kyc.php');
                    saveStore(store);
                    return sendJson(res, { success: true, message: 'تم تحديث حالة التحقق من العميل بنجاح.' });
                }
                const rec = store.project_legal_docs.find(d => d.id === Number(input.id));
                if (!rec) return sendJson(res, { success: false, message: 'السجل غير موجود.' }, 404);
                if (!canAccessProject(store, rec.project_id, user)) return sendJson(res, { success: false, message: 'غير مصرح لك بمراجعة مستندات مشروع خارج نطاق صلاحياتك.' }, 403);
                rec.verification_status = status;
                rec.reviewer_notes = input.reviewer_notes || null;
                rec.reviewed_by = user.id;
                const proj = store.projects.find(p => p.id === rec.project_id);
                if (proj) addNotification(store, proj.user_id, 'تحديث حالة المستندات القانونية للمشروع (KYB)', `حالة المستندات القانونية الآن: ${KYC_STATUS_LABELS[status]}.`, 'kyc.php');
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تحديث حالة المستندات القانونية للمشروع بنجاح.' });
            }
        }

        if (pathname === '/api/repayments.php') {
            const authReqs = getAuthorizedRequests(store, user);
            if (method === 'GET') {
                const reqFilterId = Number(parsed.query.request_id || 0);
                const repayments = store.loan_repayments
                    .filter(lr => authReqs.some(r => r.id === lr.funding_request_id) && (!reqFilterId || lr.funding_request_id === reqFilterId))
                    .map(lr => {
                        const fr = store.funding_requests.find(r => r.id === lr.funding_request_id) || {};
                        const er = enrichRequest(store, fr);
                        const recUser = lr.recorded_by ? store.users.find(u => u.id === lr.recorded_by) : null;
                        return { ...lr, request_code: er.request_code || '', project_name: er.project_name || '', entity_name: er.entity_name || '', owner_name: er.owner_name || '', recorded_by_name: recUser ? recUser.full_name : '—' };
                    })
                    .sort((a, b) => (b.funding_request_id - a.funding_request_id) || (a.installment_number - b.installment_number));
                const approved_requests = authReqs
                    .filter(r => ['approved', 'conditional'].includes(r.status))
                    .map(r => {
                        const er = enrichRequest(store, r);
                        const dec = store.financing_decisions.find(d => d.funding_request_id === r.id) || {};
                        return { id: r.id, request_code: r.request_code, project_name: er.project_name, entity_name: er.entity_name, approved_amount: dec.approved_amount || 0, approved_months: dec.approved_months || 0, annual_rate_percent: dec.annual_rate_percent || 0, decision_date: dec.decision_date || '' };
                    })
                    .reverse();
                return sendJson(res, { success: true, repayments, approved_requests });
            }
            if (!['admin', 'entity_rep'].includes(user.role)) {
                return sendJson(res, { success: false, message: 'تسجيل وتوليد الأقساط الفعلية مقتصر على ممثل جهة التمويل أو مدير النظام فقط.' }, 403);
            }
            if (method === 'POST' && input.action === 'generate') {
                const reqId = Number(input.funding_request_id || 0);
                const reqObj = authReqs.find(r => r.id === reqId);
                if (!reqObj) return sendJson(res, { success: false, message: 'طلب التمويل غير موجود أو غير تابع لجهتك.' }, 404);
                const dec = store.financing_decisions.find(d => d.funding_request_id === reqId && ['approved', 'conditional'].includes(d.decision));
                if (!dec) return sendJson(res, { success: false, message: 'يجب إصدار قرار موافقة على التمويل أولًا قبل توليد جدول السداد.' }, 422);
                const added = generateRepaymentInstallments(store, reqObj, dec, user.id);
                logActivity(store, user.id, 'توليد_جدول_سداد', 'loan_repayments', reqId, `توليد ${added} قسطًا للطلب ${reqObj.request_code}`);
                addNotification(store, reqObj.user_id, `جدول الأقساط الفعلي للطلب ${reqObj.request_code}`, 'تم اعتماد وتجهيز جدول مواعيد سداد الأقساط لتمويلك.', 'repayments.php');
                saveStore(store);
                return sendJson(res, { success: true, message: `تم توليد/استكمال جدول الأقساط بنجاح (${added} قسط جديد).` });
            }
            if (method === 'PUT') {
                const existing = store.loan_repayments.find(lr => lr.id === Number(input.id || 0));
                if (!existing) return sendJson(res, { success: false, message: 'سجل القسط غير موجود.' }, 404);
                const reqObj = store.funding_requests.find(r => r.id === existing.funding_request_id);
                if (!reqObj || (user.role === 'entity_rep' && reqObj.financing_entity_id !== user.financing_entity_id)) {
                    return sendJson(res, { success: false, message: 'غير مصرح لك بتعديل قسط لجهة تمويل أخرى.' }, 403);
                }
                const paidAmount = Number(input.paid_amount || 0);
                let status = String(input.status || 'pending');
                if (paidAmount < 0 || !REPAYMENT_STATUSES[status]) {
                    return sendJson(res, { success: false, message: 'يرجى التحقق من المبلغ المدفوع وحالة القسط.' }, 422);
                }
                if (paidAmount >= Number(existing.due_amount) && status === 'pending') status = 'paid';
                existing.paid_amount = paidAmount;
                existing.paid_date = input.paid_date || null;
                existing.payment_method = input.payment_method ? String(input.payment_method).trim() : null;
                existing.reference_no = input.reference_no ? String(input.reference_no).trim() : null;
                existing.status = status;
                existing.notes = input.notes ? String(input.notes).trim() : null;
                existing.recorded_by = user.id;
                logActivity(store, user.id, 'تسجيل_سداد_قسط', 'loan_repayments', existing.id, `تحديث القسط #${existing.installment_number} للطلب ${reqObj.request_code} (${status})`);
                addNotification(store, reqObj.user_id, `تحديث حالة القسط #${existing.installment_number} (${reqObj.request_code})`, `الحالة الحالية: ${REPAYMENT_STATUSES[status] || status}`, 'repayments.php');
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم تسجيل بيانات السداد وتحديث القسط بنجاح.' });
            }
        }

        if (pathname === '/api/comments.php') {
            const authReqs = getAuthorizedRequests(store, user);
            if (method === 'GET') {
                const reqId = Number(parsed.query.request_id || 0);
                if (!reqId || !authReqs.some(r => r.id === reqId)) {
                    return sendJson(res, { success: false, message: 'طلب التمويل غير موجود أو غير مصرح لك بعرض مراسلاته.' }, 403);
                }
                const comments = store.request_comments
                    .filter(c => c.funding_request_id === reqId && (user.role !== 'project_owner' || Number(c.is_internal) === 0))
                    .map(c => {
                        const u = store.users.find(x => x.id === c.user_id) || {};
                        return { ...c, author_name: u.full_name || 'مستخدم', author_role: u.role || '' };
                    });
                return sendJson(res, { success: true, comments });
            }
            if (method === 'POST') {
                const reqId = Number(input.funding_request_id || 0);
                const reqObj = authReqs.find(r => r.id === reqId);
                if (!reqObj) return sendJson(res, { success: false, message: 'طلب التمويل غير موجود أو غير مصرح لك بالمراسلة عليه.' }, 403);
                const message = String(input.message || '').trim();
                if (!message) return sendJson(res, { success: false, message: 'يرجى كتابة نص الرسالة أو الاستفسار.' }, 422);
                const isInternal = (user.role !== 'project_owner' && Number(input.is_internal || 0) ? 1 : 0);
                const rec = {
                    id: nextId(store.request_comments),
                    funding_request_id: reqId,
                    user_id: user.id,
                    message,
                    is_internal: isInternal,
                    created_at: new Date().toISOString().slice(0, 19).replace('T', ' '),
                };
                store.request_comments.push(rec);
                logActivity(store, user.id, 'إضافة_تعليق_طلب', 'request_comments', rec.id, `رسالة على الطلب ${reqObj.request_code}`);
                if (user.role === 'project_owner') {
                    if (reqObj.assigned_analyst_id) addNotification(store, reqObj.assigned_analyst_id, `رد جديد من صاحب المشروع (${reqObj.request_code})`, message.slice(0, 120), 'requests.php');
                    notifyRole(store, 'entity_rep', `رسالة جديدة على الطلب ${reqObj.request_code}`, message.slice(0, 120), 'requests.php', reqObj.financing_entity_id);
                } else if (isInternal === 0) {
                    addNotification(store, reqObj.user_id, `رسالة جديدة بخصوص طلبك ${reqObj.request_code}`, message.slice(0, 120), 'requests.php');
                }
                saveStore(store);
                return sendJson(res, { success: true, message: 'تم إرسال الرسالة بنجاح.', id: rec.id }, 201);
            }
        }

        return sendJson(res, { success: false, message: 'نقطة API غير موجودة.' }, 404);
    }

    // 3. صفحات الدخول والتسجيل والصفحة الرئيسية
    if (pathname === '/index.php') return sendHtml(res, renderIndexPage(user, session.data.csrf));
    if (pathname === '/logout.php') {
        if (method !== 'POST' || !input.csrf_token || input.csrf_token !== session.data.csrf) {
            return redirect(res, user ? 'dashboard.php' : 'login.php');
        }
        sessions.delete(session.sid);
        return redirect(res, 'login.php');
    }
    if (pathname === '/setup.php') {
        const alreadyInitialized = store.users.length > 0;
        const isLocal = clientIp === '127.0.0.1' || clientIp === '::1' || clientIp === '::ffff:127.0.0.1';
        if (alreadyInitialized && (!user || user.role !== 'admin')) {
            return sendHtml(res, '<html lang="ar" dir="rtl"><body style="font-family:Cairo,sans-serif;padding:40px;text-align:center;"><h2>صفحة التهيئة مقفلة للأمان</h2><p>النظام مُهيأ بالفعل. لإعادة ضبط قاعدة البيانات يجب تسجيل الدخول بحساب مدير النظام (Admin).</p><a href="login.php">تسجيل الدخول</a></body></html>', 403);
        }
        if (!alreadyInitialized && APP_ENV !== 'local' && !isLocal) {
            return sendHtml(res, renderForbiddenPage(), 403);
        }
        if (method === 'POST') {
            const token = input.csrf_token || '';
            if (!token || token !== session.data.csrf) {
                return sendHtml(res, 'رمز الأمان CSRF غير صالح.', 419);
            }
            saveStore(createInitialStore());
            return sendHtml(res, renderSetupPage('تمت إعادة ضبط وتهيئة البيانات التجريبية بنجاح!', session.data.csrf));
        }
        return sendHtml(res, renderSetupPage(null, session.data.csrf));
    }
    if (pathname === '/login.php') {
        if (user) return redirect(res, 'dashboard.php');
        if (method === 'POST') {
            if (input.csrf_token !== session.data.csrf) return sendHtml(res, renderLoginPage(session.data.csrf, 'انتهت صلاحية الجلسة، يرجى المحاولة مجددًا.'));
            const email = String(input.email || '').trim().toLowerCase();
            if (!checkRateLimit('login_ip', clientIp, 20, 15 * 60 * 1000) || !checkRateLimit('login_email', email, 10, 15 * 60 * 1000)) {
                return sendHtml(res, renderLoginPage(session.data.csrf, 'تم تجاوز عدد محاولات الدخول المسموح بها. يرجى المحاولة بعد 15 دقيقة.', email), 429);
            }
            const found = store.users.find(u => u.email === email);
            if (!found || !verifyPassword(String(input.password || ''), found.password_hash)) {
                return sendHtml(res, renderLoginPage(session.data.csrf, 'بيانات الدخول غير صحيحة.', email));
            }
            if (found.status !== 'active') return sendHtml(res, renderLoginPage(session.data.csrf, 'هذا الحساب معطل حاليًا.', email));
            rotateSession(req, res, session, found.id);
            logActivity(store, found.id, 'تسجيل_دخول', 'users', found.id, 'تسجيل دخول ناجح');
            saveStore(store);
            return redirect(res, 'dashboard.php');
        }
        return sendHtml(res, renderLoginPage(session.data.csrf));
    }
    if (pathname === '/forgot_password.php') {
        if (user) return redirect(res, 'dashboard.php');
        if (method === 'GET' && parsed.query.token) {
            session.data.pendingResetToken = String(parsed.query.token).trim();
            return redirect(res, 'forgot_password.php');
        }
        const tok = String(session.data.pendingResetToken || input.token || '').trim();
        if (method === 'POST') {
            if (input.csrf_token !== session.data.csrf) return sendHtml(res, renderForgotPasswordPage(session.data.csrf, tok, 'انتهت صلاحية الجلسة.'));
            if (!checkRateLimit('forgot_ip', clientIp, 10, 15 * 60 * 1000)) {
                return sendHtml(res, renderForgotPasswordPage(session.data.csrf, tok, 'تم تجاوز الحد المسموح لمحاولات استعادة كلمة المرور.'), 429);
            }
            if (tok) {
                const np = String(input.new_password || '');
                const pwErr = validateStrongPassword(np);
                if (pwErr) return sendHtml(res, renderForgotPasswordPage(session.data.csrf, tok, pwErr));
                if (np !== String(input.confirm_password || '')) return sendHtml(res, renderForgotPasswordPage(session.data.csrf, tok, 'كلمتا المرور غير متطابقتين.'));
                const tHash = crypto.createHash('sha256').update(tok).digest('hex');
                const rec = store.password_resets.find(r => r.token_hash === tHash && !r.used_at && r.expires_at > Date.now());
                if (!rec) {
                    delete session.data.pendingResetToken;
                    return sendHtml(res, renderForgotPasswordPage(session.data.csrf, '', 'رابط إعادة التعيين غير صالح أو منتهي الصلاحية.'));
                }
                const targetU = store.users.find(u => u.id === rec.user_id);
                if (targetU) targetU.password_hash = hashPassword(np);
                store.password_resets.filter(r => r.user_id === rec.user_id && !r.used_at).forEach(r => { r.used_at = Date.now(); });
                delete session.data.pendingResetToken;
                rotateSession(req, res, session, null);
                logActivity(store, rec.user_id, 'إعادة_تعيين_كلمة_المرور', 'users', rec.user_id, 'إعادة تعيين كلمة المرور');
                saveStore(store);
                return sendHtml(res, renderForgotPasswordPage(session.data.csrf, '', null, 'تم تحديث كلمة المرور بنجاح! يمكنك الآن تسجيل الدخول.'));
            }
            const email = String(input.email || '').trim().toLowerCase();
            if (!email.includes('@')) return sendHtml(res, renderForgotPasswordPage(session.data.csrf, '', 'يرجى إدخال بريد إلكتروني صحيح.'));
            if (!checkRateLimit('forgot_email', email, 5, 15 * 60 * 1000)) {
                return sendHtml(res, renderForgotPasswordPage(session.data.csrf, '', 'تم تجاوز الحد المسموح لهذا البريد. يرجى المحاولة لاحقًا.'), 429);
            }
            const found = store.users.find(u => u.email === email && u.status === 'active');
            let link = null;
            if (found) {
                store.password_resets.filter(r => r.user_id === found.id && !r.used_at).forEach(r => { r.used_at = Date.now(); });
                const rawTok = crypto.randomBytes(32).toString('hex');
                const tHash = crypto.createHash('sha256').update(rawTok).digest('hex');
                store.password_resets.push({ id: nextId(store.password_resets), user_id: found.id, token_hash: tHash, expires_at: Date.now() + 15 * 60 * 1000, used_at: null });
                saveStore(store);
                const isLocal = clientIp === '127.0.0.1' || clientIp === '::1' || clientIp === '::ffff:127.0.0.1';
                if (APP_ENV === 'local' && APP_DEMO_MODE && isLocal) {
                    link = 'forgot_password.php?token=' + encodeURIComponent(rawTok);
                }
            }
            return sendHtml(res, renderForgotPasswordPage(session.data.csrf, '', null, 'إذا كان البريد الإلكتروني مسجلًا ونشطًا، فسيتم إرسال تعليمات إعادة التعيين إليه (صالح لمدة 15 دقيقة).', link));
        }
        return sendHtml(res, renderForgotPasswordPage(session.data.csrf, tok));
    }
    if (pathname === '/register.php') {
        if (user) return redirect(res, 'dashboard.php');
        if (method === 'POST') {
            if (input.csrf_token !== session.data.csrf) return sendHtml(res, renderRegisterPage(session.data.csrf, 'رمز الأمان غير صالح.', input));
            if (!checkRateLimit('register_ip', clientIp, 5, 15 * 60 * 1000)) {
                return sendHtml(res, renderRegisterPage(session.data.csrf, 'تم تجاوز الحد المسموح لإنشاء الحسابات مؤقتًا.', input), 429);
            }
            const email = String(input.email || '').trim().toLowerCase();
            if (!input.full_name || !email.includes('@') || !input.phone) return sendHtml(res, renderRegisterPage(session.data.csrf, 'يرجى استيفاء الاسم والبريد الإلكتروني ورقم الهاتف.', input));
            const pwErr = validateStrongPassword(String(input.password || ''));
            if (pwErr) return sendHtml(res, renderRegisterPage(session.data.csrf, pwErr, input));
            if (input.password !== input.confirm_password) return sendHtml(res, renderRegisterPage(session.data.csrf, 'كلمتا المرور غير متطابقتين.', input));
            if (store.users.some(u => u.email === email)) return sendHtml(res, renderRegisterPage(session.data.csrf, 'هذا البريد الإلكتروني مسجل مسبقًا.', input));
            const newUser = { id: nextId(store.users), full_name: String(input.full_name).trim(), email, phone: String(input.phone).trim(), password_hash: hashPassword(String(input.password)), role: 'project_owner', financing_entity_id: null, job_title: null, national_id: input.national_id || null, city: input.city || null, status: 'active', created_at: new Date().toISOString().slice(0, 19).replace('T', ' ') };
            store.users.push(newUser);
            rotateSession(req, res, session, newUser.id);
            logActivity(store, newUser.id, 'تسجيل_حساب_جديد', 'users', newUser.id, 'تسجيل صاحب مشروع جديد');
            saveStore(store);
            return redirect(res, 'dashboard.php');
        }
        return sendHtml(res, renderRegisterPage(session.data.csrf));
    }

    // 4. صفحات لوحة التحكم المحمية
    const pageRoles = {
        '/dashboard.php': ['admin', 'project_owner', 'analyst', 'entity_rep'],
        '/owners.php': ['admin', 'analyst'],
        '/kyc.php': ['admin', 'project_owner', 'analyst', 'entity_rep'],
        '/projects.php': ['admin', 'project_owner', 'analyst', 'entity_rep'],
        '/revenues.php': ['admin', 'project_owner', 'analyst'],
        '/expenses.php': ['admin', 'project_owner', 'analyst'],
        '/requests.php': ['admin', 'project_owner', 'analyst', 'entity_rep'],
        '/analysis.php': ['admin', 'project_owner', 'analyst', 'entity_rep'],
        '/decisions.php': ['admin', 'project_owner', 'analyst', 'entity_rep'],
        '/repayments.php': ['admin', 'project_owner', 'analyst', 'entity_rep'],
        '/entities.php': ['admin', 'project_owner', 'analyst', 'entity_rep'],
        '/reports.php': ['admin', 'project_owner', 'analyst', 'entity_rep'],
        '/profile.php': ['admin', 'project_owner', 'analyst', 'entity_rep'],
        '/users.php': ['admin'],
    };

    if (pageRoles[pathname]) {
        if (!user) return redirect(res, 'login.php');
        if (!pageRoles[pathname].includes(user.role)) return sendHtml(res, renderForbiddenPage(), 403);
        return sendHtml(res, renderPhpPage(pathname.slice(1), user, session.data.csrf));
    }

    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
});

server.listen(PORT, '127.0.0.1', () => {
    console.log(`Tamweel server running at http://localhost:${PORT}`);
});
