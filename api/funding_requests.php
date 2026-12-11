<?php
/**
 * API طلبات التمويل (تقديم الطلبات، متابعة الحالة، إسناد المحلل، وتقييد الصلاحيات)
 */

declare(strict_types=1);

require_once __DIR__ . '/../includes/auth.php';

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
require_api_csrf();

$user = require_api_auth();
$pdo = get_db();
$role = $user['role'];

if ($method === 'GET') {
    if (!empty($_GET['id'])) {
        $reqId = (int)$_GET['id'];
        $req = fetch_authorized_request($pdo, $reqId, $user);
        if (!$req) {
            json_response(['success' => false, 'message' => 'طلب التمويل غير موجود أو لا تملك صلاحية عرضه.'], 404);
        }

        $analysisStmt = $pdo->prepare(
            'SELECT fa.*, u.full_name AS analyst_name
             FROM financial_analyses fa
             INNER JOIN users u ON u.id = fa.analyst_id
             WHERE fa.funding_request_id = ? LIMIT 1'
        );
        $analysisStmt->execute([$reqId]);
        $analysis = $analysisStmt->fetch() ?: null;
        if ($analysis && $role === 'project_owner' && (int)$analysis['visible_to_owner'] !== 1) {
            $analysis = null;
        }

        $decisionStmt = $pdo->prepare(
            'SELECT fd.*, u.full_name AS rep_name
             FROM financing_decisions fd
             INNER JOIN users u ON u.id = fd.entity_rep_id
             WHERE fd.funding_request_id = ? LIMIT 1'
        );
        $decisionStmt->execute([$reqId]);
        $decision = $decisionStmt->fetch() ?: null;

        $kycStmt = $pdo->prepare('SELECT verification_status, bank_name, iban FROM customer_kyc WHERE user_id = ? LIMIT 1');
        $kycStmt->execute([(int)$req['user_id']]);
        $kyc = $kycStmt->fetch() ?: null;
        if ($kyc) {
            $kyc['iban_masked'] = mask_sensitive_value($kyc['iban']);
            unset($kyc['iban']);
        }

        $kybStmt = $pdo->prepare(
            'SELECT id, verification_status, legal_form, commercial_register_no, tax_card_no,
                    guarantee_type, guarantee_details,
                    cr_document_file, tax_document_file, tax_return_file,
                    monthly_income_proof_file, capital_proof_file, license_document_file, guarantee_document_file
             FROM project_legal_docs WHERE project_id = ? LIMIT 1'
        );
        $kybStmt->execute([(int)$req['project_id']]);
        $kyb = $kybStmt->fetch() ?: null;

        json_response([
            'success'  => true,
            'request'  => $req,
            'analysis' => $analysis,
            'decision' => $decision,
            'kyc'      => $kyc,
            'kyb'      => $kyb,
        ]);
    }

    $where = '1=1';
    $params = [];

    if ($role === 'project_owner') {
        $where = 'fr.user_id = ?';
        $params[] = (int)$user['id'];
    } elseif ($role === 'analyst') {
        $where = '(fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL)';
        $params[] = (int)$user['id'];
    } elseif ($role === 'entity_rep') {
        $where = 'fr.financing_entity_id = ?';
        $params[] = (int)($user['financing_entity_id'] ?? 0);
    }

    $stmt = $pdo->prepare(
        "SELECT fr.*, p.name AS project_name, p.sector AS project_sector,
                fe.name AS entity_name, fe.annual_rate_percent AS entity_rate,
                u.full_name AS owner_name, a.full_name AS analyst_name,
                (SELECT COUNT(*) FROM financial_analyses fa WHERE fa.funding_request_id = fr.id) AS has_analysis,
                (SELECT COUNT(*) FROM financing_decisions fd WHERE fd.funding_request_id = fr.id) AS has_decision
         FROM funding_requests fr
         INNER JOIN projects p ON p.id = fr.project_id
         INNER JOIN financing_entities fe ON fe.id = fr.financing_entity_id
         INNER JOIN users u ON u.id = fr.user_id
         LEFT JOIN users a ON a.id = fr.assigned_analyst_id
         WHERE $where
         ORDER BY fr.id DESC"
    );
    $stmt->execute($params);
    $requests = $stmt->fetchAll();

    $projects = [];
    if ($role === 'project_owner') {
        $pStmt = $pdo->prepare("SELECT id, name, user_id FROM projects WHERE user_id = ? AND status != 'archived' ORDER BY name ASC");
        $pStmt->execute([(int)$user['id']]);
        $projects = $pStmt->fetchAll();
    } elseif ($role === 'admin') {
        $projects = $pdo->query("SELECT id, name, user_id FROM projects WHERE status != 'archived' ORDER BY name ASC")->fetchAll();
    }

    $entities = $pdo->query("SELECT id, name, min_amount, max_amount, max_term_months, annual_rate_percent FROM financing_entities WHERE status = 'active' ORDER BY name ASC")->fetchAll();

    $analysts = [];
    if ($role === 'admin') {
        $analysts = $pdo->query("SELECT id, full_name FROM users WHERE role = 'analyst' AND status = 'active' ORDER BY full_name ASC")->fetchAll();
    }

    json_response([
        'success'  => true,
        'requests' => $requests,
        'projects' => $projects,
        'entities' => $entities,
        'analysts' => $analysts,
    ]);
}

$input = get_json_input();

if ($method === 'POST') {
    if (!in_array($role, ['admin', 'project_owner'], true)) {
        json_response(['success' => false, 'message' => 'تقديم طلبات التمويل متاح لصاحب المشروع أو مدير النظام فقط.'], 403);
    }

    $projectId = (int)($input['project_id'] ?? 0);
    $entityId = (int)($input['financing_entity_id'] ?? 0);
    $requestedAmount = parse_decimal($input['requested_amount'] ?? 0);
    $repaymentMonths = (int)($input['repayment_months'] ?? 0);
    $purpose = clean_string($input['purpose'] ?? '', 2500);
    $requestDate = validate_date($input['request_date'] ?? date('Y-m-d')) ?? date('Y-m-d');
    $notes = clean_string($input['notes'] ?? '', 2000);
    $assignedAnalystId = ($role === 'admin' && !empty($input['assigned_analyst_id'])) ? (int)$input['assigned_analyst_id'] : null;

    if ($projectId <= 0 || $entityId <= 0 || $requestedAmount <= 0 || $repaymentMonths <= 0 || $purpose === '') {
        json_response(['success' => false, 'message' => 'يرجى تحديد المشروع وجهة التمويل والمبلغ ومدة السداد والغرض من التمويل.'], 422);
    }

    $projStmt = $pdo->prepare('SELECT id, user_id FROM projects WHERE id = ? LIMIT 1');
    $projStmt->execute([$projectId]);
    $project = $projStmt->fetch();
    if (!$project) {
        json_response(['success' => false, 'message' => 'المشروع المحدد غير موجود.'], 404);
    }
    if ($role === 'project_owner' && (int)$project['user_id'] !== (int)$user['id']) {
        json_response(['success' => false, 'message' => 'لا يمكنك تقديم طلب تمويل لمشروع لا تملكه.'], 403);
    }

    // التحقق الإلزامي من اكتمال واعتماد ملف العميل (KYC) ومستندات إثبات الدخل ورأس المال والسجل الضريبي لضمان السداد
    if ($role === 'project_owner') {
        $kycChk = $pdo->prepare('SELECT legal_consent, verification_status FROM customer_kyc WHERE user_id = ? LIMIT 1');
        $kycChk->execute([(int)$user['id']]);
        $kycRow = $kycChk->fetch();
        if (!$kycRow || (int)$kycRow['legal_consent'] !== 1) {
            json_response([
                'success' => false,
                'message' => 'يجب استكمال بيانات الهوية والحساب البنكي والموافقة القانونية في صفحة "الملف القانوني والبنكي" قبل تقديم طلب التمويل.',
            ], 422);
        }
        if ($kycRow['verification_status'] !== 'verified') {
            json_response([
                'success' => false,
                'message' => $kycRow['verification_status'] === 'rejected'
                    ? 'تم رفض ملف التحقق الشخصي والبنكي (KYC)؛ يرجى تصحيح المستندات وإعادة إرسالها للمراجعة.'
                    : 'يجب اعتماد ملف التحقق الشخصي والبنكي (KYC) من قِبل الإدارة أو المحلل قبل تقديم طلب التمويل.',
            ], 422);
        }

        $kybChk = $pdo->prepare('SELECT * FROM project_legal_docs WHERE project_id = ? LIMIT 1');
        $kybChk->execute([$projectId]);
        $kybRow = $kybChk->fetch();
        $missing = [];
        if (!$kybRow || empty($kybRow['cr_document_file'])) $missing[] = 'السجل التجاري';
        if (!$kybRow || empty($kybRow['tax_document_file'])) $missing[] = 'السجل/البطاقة الضريبية';
        if (!$kybRow || empty($kybRow['monthly_income_proof_file'])) $missing[] = 'إثبات الدخل الشهري';
        if (!$kybRow || empty($kybRow['capital_proof_file'])) $missing[] = 'إثبات رأس المال';
        if ($missing) {
            json_response([
                'success' => false,
                'message' => 'لا يمكن تقديم طلب التمويل قبل إرفاق مستندات ضمان السداد للمشروع في صفحة "الملف القانوني والبنكي": ' . implode('، ', $missing) . '.',
            ], 422);
        }
        if ($kybRow['verification_status'] !== 'verified') {
            json_response([
                'success' => false,
                'message' => $kybRow['verification_status'] === 'rejected'
                    ? 'تم رفض المستندات القانونية للمشروع (KYB)؛ يرجى تصحيحها وإعادة إرسالها للمراجعة.'
                    : 'يجب اعتماد المستندات القانونية للمشروع (KYB) قبل تقديم طلب التمويل.',
            ], 422);
        }
    }

    $entStmt = $pdo->prepare("SELECT * FROM financing_entities WHERE id = ? AND status = 'active' LIMIT 1");
    $entStmt->execute([$entityId]);
    $entity = $entStmt->fetch();
    if (!$entity) {
        json_response(['success' => false, 'message' => 'جهة التمويل المحددة غير متاحة أو غير نشطة.'], 422);
    }
    if ($requestedAmount < (float)$entity['min_amount'] || $requestedAmount > (float)$entity['max_amount']) {
        json_response([
            'success' => false,
            'message' => sprintf(
                'مبلغ التمويل المطلوب يجب أن يكون ضمن حدود جهة التمويل (%s إلى %s).',
                format_money((float)$entity['min_amount']),
                format_money((float)$entity['max_amount'])
            ),
        ], 422);
    }
    if ($repaymentMonths > (int)$entity['max_term_months']) {
        json_response([
            'success' => false,
            'message' => 'مدة السداد المطلوبة تتجاوز الحد الأقصى المسموح لدى جهة التمويل (' . (int)$entity['max_term_months'] . ' شهرًا).',
        ], 422);
    }

    $requestCode = generate_request_code($pdo);
    $stmt = $pdo->prepare(
        'INSERT INTO funding_requests
         (request_code, project_id, user_id, financing_entity_id, assigned_analyst_id, requested_amount, repayment_months, purpose, request_date, status, notes)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    );
    $initialStatus = $assignedAnalystId ? 'under_study' : 'pending';
    $stmt->execute([
        $requestCode,
        $projectId,
        (int)$project['user_id'],
        $entityId,
        $assignedAnalystId,
        $requestedAmount,
        $repaymentMonths,
        $purpose,
        $requestDate,
        $initialStatus,
        $notes ?: null,
    ]);
    $newId = (int)$pdo->lastInsertId();

    $pdo->prepare("UPDATE projects SET status = 'under_study' WHERE id = ? AND status = 'active'")->execute([$projectId]);
    log_activity($pdo, (int)$user['id'], 'تقديم_طلب_تمويل', 'funding_requests', $newId, "تقديم الطلب {$requestCode} بمبلغ {$requestedAmount}");
    notify_role($pdo, 'admin', "طلب تمويل جديد {$requestCode}", "تم تقديم طلب تمويل جديد بمبلغ " . format_money($requestedAmount) . ".", 'requests.php');
    notify_role($pdo, 'entity_rep', "طلب تمويل وارد {$requestCode}", "تم استلام طلب تمويل جديد موجه لجهة التمويل الخاصة بكم.", 'requests.php', $entityId);
    if ($assignedAnalystId) {
        create_notification($pdo, $assignedAnalystId, "تم إسناد الطلب {$requestCode} إليك", "يرجى مراجعة الطلب وإعداد التحليل المالي.", "analysis.php?request_id={$newId}");
    }

    json_response(['success' => true, 'message' => "تم تقديم طلب التمويل بنجاح برقم {$requestCode}.", 'id' => $newId], 201);
}

if ($method === 'PUT') {
    $id = (int)($input['id'] ?? 0);
    $existing = fetch_authorized_request($pdo, $id, $user);
    if (!$existing) {
        json_response(['success' => false, 'message' => 'طلب التمويل غير موجود أو غير مصرح لك بتعديله.'], 404);
    }

    if ($role === 'entity_rep') {
        json_response(['success' => false, 'message' => 'يمكن لممثل جهة التمويل إصدار القرار من شاشة قرارات التمويل وليس تعديل بيانات الطلب.'], 403);
    }

    if ($role === 'analyst') {
        // المحلل يمكنه استلام الطلب أو تحويل حالته إلى قيد الدراسة
        $newStatus = ($input['status'] ?? 'under_study') === 'under_study' ? 'under_study' : $existing['status'];
        if (in_array($existing['status'], ['approved', 'conditional', 'rejected', 'cancelled'], true)) {
            json_response(['success' => false, 'message' => 'لا يمكن تغيير حالة طلب تم البت فيه نهائيًا أو إلغاؤه.'], 422);
        }
        $upd = $pdo->prepare('UPDATE funding_requests SET assigned_analyst_id = ?, status = ? WHERE id = ?');
        $upd->execute([(int)$user['id'], $newStatus, $id]);
        log_activity($pdo, (int)$user['id'], 'استلام_طلب_للتحليل', 'funding_requests', $id, "إسناد الطلب {$existing['request_code']} للمحلل");
        json_response(['success' => true, 'message' => 'تم استلام طلب التمويل للمراجعة والتحليل المالي.']);
    }

    if ($role === 'project_owner') {
        if (!in_array($existing['status'], ['pending', 'under_study'], true)) {
            json_response(['success' => false, 'message' => 'لا يمكن تعديل أو إلغاء الطلب بعد مرحلة التحليل أو القرار النهائي.'], 422);
        }
        if (($input['action'] ?? '') === 'cancel' || ($input['status'] ?? '') === 'cancelled') {
            $pdo->prepare("UPDATE funding_requests SET status = 'cancelled' WHERE id = ?")->execute([$id]);
            log_activity($pdo, (int)$user['id'], 'إلغاء_طلب_تمويل', 'funding_requests', $id, "إلغاء الطلب {$existing['request_code']}");
            json_response(['success' => true, 'message' => 'تم إلغاء طلب التمويل بنجاح.']);
        }
        if ($existing['status'] !== 'pending') {
            json_response(['success' => false, 'message' => 'الطلب قيد الدراسة حاليًا ولا يمكن تعديل قيمه الأساسية.'], 422);
        }

        $requestedAmount = parse_decimal($input['requested_amount'] ?? $existing['requested_amount']);
        $repaymentMonths = (int)($input['repayment_months'] ?? $existing['repayment_months']);
        $purpose = clean_string($input['purpose'] ?? $existing['purpose'], 2500);
        $notes = clean_string($input['notes'] ?? ($existing['notes'] ?? ''), 2000);

        if ($requestedAmount < (float)$existing['entity_min_amount'] || $requestedAmount > (float)$existing['entity_max_amount']) {
            json_response(['success' => false, 'message' => 'مبلغ التمويل خارج النطاق المسموح لدى جهة التمويل.'], 422);
        }
        if ($repaymentMonths <= 0 || $repaymentMonths > (int)$existing['entity_max_term']) {
            json_response(['success' => false, 'message' => 'مدة السداد غير صالحة أو تتجاوز الحد الأقصى للجهة.'], 422);
        }

        $upd = $pdo->prepare('UPDATE funding_requests SET requested_amount=?, repayment_months=?, purpose=?, notes=? WHERE id=?');
        $upd->execute([$requestedAmount, $repaymentMonths, $purpose, $notes ?: null, $id]);
        log_activity($pdo, (int)$user['id'], 'تعديل_طلب_تمويل', 'funding_requests', $id, "تعديل الطلب {$existing['request_code']}");
        json_response(['success' => true, 'message' => 'تم تحديث طلب التمويل بنجاح.']);
    }

    // صلاحيات مدير النظام
    $assignedAnalystId = !empty($input['assigned_analyst_id']) ? (int)$input['assigned_analyst_id'] : null;
    $status = clean_string($input['status'] ?? $existing['status'], 30);
    $requestedAmount = parse_decimal($input['requested_amount'] ?? $existing['requested_amount']);
    $repaymentMonths = max(1, (int)($input['repayment_months'] ?? $existing['repayment_months']));
    $purpose = clean_string($input['purpose'] ?? $existing['purpose'], 2500);
    $notes = clean_string($input['notes'] ?? ($existing['notes'] ?? ''), 2000);

    if (!in_array($status, array_keys(get_request_statuses()), true)) {
        $status = $existing['status'];
    }
    if ($assignedAnalystId && $status === 'pending') {
        $status = 'under_study';
    }

    $upd = $pdo->prepare(
        'UPDATE funding_requests SET assigned_analyst_id=?, status=?, requested_amount=?, repayment_months=?, purpose=?, notes=? WHERE id=?'
    );
    $upd->execute([$assignedAnalystId, $status, $requestedAmount, $repaymentMonths, $purpose, $notes ?: null, $id]);
    if ($assignedAnalystId && (int)$existing['assigned_analyst_id'] !== $assignedAnalystId) {
        create_notification($pdo, $assignedAnalystId, "إسناد طلب تمويل {$existing['request_code']}", "تم إسناد طلب التمويل رقم {$existing['request_code']} إليك للدراسة المالية.", "analysis.php?request_id={$id}");
    }
    log_activity($pdo, (int)$user['id'], 'تحديث_طلب_تمويل', 'funding_requests', $id, "تحديث الطلب {$existing['request_code']} (الحالة: {$status})");
    json_response(['success' => true, 'message' => 'تم تحديث بيانات طلب التمويل بنجاح.']);
}

if ($method === 'DELETE') {
    if (!in_array($role, ['admin', 'project_owner'], true)) {
        json_response(['success' => false, 'message' => 'ليس لديك صلاحية حذف طلبات التمويل.'], 403);
    }
    $id = (int)($input['id'] ?? ($_GET['id'] ?? 0));
    $existing = fetch_authorized_request($pdo, $id, $user);
    if (!$existing) {
        json_response(['success' => false, 'message' => 'طلب التمويل غير موجود أو غير مصرح لك بحذفه.'], 404);
    }
    if ($role === 'project_owner' && !in_array($existing['status'], ['pending', 'cancelled'], true)) {
        json_response(['success' => false, 'message' => 'يمكن حذف الطلب فقط إذا كان جديدًا أو ملغى.'], 422);
    }

    // منع حذف أي طلب تمويل صدر له قرار رسمي أو أقساط سداد حفاظًا على السجلات المالية
    $decChk = $pdo->prepare('SELECT COUNT(*) FROM financing_decisions WHERE funding_request_id = ?');
    $decChk->execute([$id]);
    $repChk = $pdo->prepare('SELECT COUNT(*) FROM loan_repayments WHERE funding_request_id = ?');
    $repChk->execute([$id]);
    if ((int)$decChk->fetchColumn() > 0 || (int)$repChk->fetchColumn() > 0) {
        json_response(['success' => false, 'message' => 'لا يمكن حذف طلب تمويل مرتبط بقرار رسمي أو جدول أقساط سداد.'], 409);
    }

    try {
        $pdo->prepare('DELETE FROM funding_requests WHERE id = ?')->execute([$id]);
    } catch (PDOException $e) {
        json_response(['success' => false, 'message' => 'تعذر حذف طلب التمويل لارتباطه بسجلات مالية قائمة.'], 409);
    }
    log_activity($pdo, (int)$user['id'], 'حذف_طلب_تمويل', 'funding_requests', $id, "حذف الطلب {$existing['request_code']}");
    json_response(['success' => true, 'message' => 'تم حذف طلب التمويل بنجاح.']);
}

json_response(['success' => false, 'message' => 'طريقة الطلب غير مدعومة.'], 405);
