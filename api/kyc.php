<?php
/**
 * API التحقق من العميل (KYC)، البيانات البنكية، والمستندات القانونية للمشروع (KYB)
 */

declare(strict_types=1);

require_once __DIR__ . '/../includes/auth.php';

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
require_api_csrf();

$user = require_api_auth();
$pdo = get_db();
$role = $user['role'];

$kycDir = UPLOAD_BASE_DIR . '/kyc';
$kybDir = UPLOAD_BASE_DIR . '/kyb';
if (!is_dir($kycDir)) mkdir($kycDir, 0750, true);
if (!is_dir($kybDir)) mkdir($kybDir, 0750, true);

function save_compliance_upload(?string $b64, ?string $originalName, string $destDir, string $prefix): ?string
{
    if (!$b64 || !$originalName) {
        return null;
    }
    if (str_contains($b64, ',')) {
        $b64 = explode(',', $b64, 2)[1];
    }
    $binary = base64_decode($b64, true);
    if ($binary === false || strlen($binary) === 0) {
        throw new InvalidArgumentException('محتوى الملف المرفوع غير صالح.');
    }
    if (strlen($binary) > 5 * 1024 * 1024) {
        throw new InvalidArgumentException('الحد الأقصى لحجم الملف هو 5 ميجابايت.');
    }
    $ext = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
    $verifiedMime = validate_upload_binary($binary, $ext);
    if ($verifiedMime === null) {
        throw new InvalidArgumentException('محتوى الملف لا يطابق الأنواع المسموحة (PDF, PNG, JPG, WEBP).');
    }
    $stored = sprintf('%s_%s.%s', $prefix, bin2hex(random_bytes(8)), $ext);
    file_put_contents($destDir . DIRECTORY_SEPARATOR . $stored, $binary);
    return $stored;
}

if ($method === 'GET') {
    // تنزيل مستند محمي بالصلاحيات وتسجيله في سجل النشاط
    if (!empty($_GET['download']) && !empty($_GET['id'])) {
        $docType = clean_string($_GET['download'], 30);
        $recId = (int)$_GET['id'];

        $kycCols = ['id_front' => 'id_front_file', 'id_back' => 'id_back_file'];
        $kybCols = [
            'cr_doc'        => 'cr_document_file',
            'tax_doc'       => 'tax_document_file',
            'tax_return'    => 'tax_return_file',
            'income_proof'  => 'monthly_income_proof_file',
            'capital_proof' => 'capital_proof_file',
            'license_doc'   => 'license_document_file',
            'guarantee_doc' => 'guarantee_document_file',
        ];

        if (isset($kycCols[$docType])) {
            $stmt = $pdo->prepare('SELECT * FROM customer_kyc WHERE id = ? LIMIT 1');
            $stmt->execute([$recId]);
            $rec = $stmt->fetch();
            if (!$rec || empty($rec[$kycCols[$docType]])) {
                http_response_code(404);
                exit('المستند غير موجود.');
            }
            if (!can_access_kyc_user($pdo, (int)$rec['user_id'], $user)) {
                http_response_code(403);
                exit('غير مصرح بالوصول لهذا المستند.');
            }
            $filePath = resolve_safe_upload_path($kycDir, (string)$rec[$kycCols[$docType]]);
        } elseif (isset($kybCols[$docType])) {
            $stmt = $pdo->prepare('SELECT * FROM project_legal_docs WHERE id = ? LIMIT 1');
            $stmt->execute([$recId]);
            $rec = $stmt->fetch();
            if (!$rec || empty($rec[$kybCols[$docType]])) {
                http_response_code(404);
                exit('المستند غير موجود.');
            }
            if (!can_access_project($pdo, (int)$rec['project_id'], $user)) {
                http_response_code(403);
                exit('غير مصرح بالوصول لهذا المستند.');
            }
            $filePath = resolve_safe_upload_path($kybDir, (string)$rec[$kybCols[$docType]]);
        } else {
            http_response_code(400);
            exit('نوع المستند غير صالح.');
        }

        if ($filePath === null || !is_file($filePath)) {
            http_response_code(404);
            exit('الملف غير موجود على الخادم.');
        }

        log_activity($pdo, (int)$user['id'], 'عرض_مستند_قانوني', 'compliance', $recId, "تنزيل مستند {$docType} للسجل #{$recId}");
        $ext = strtolower(pathinfo($filePath, PATHINFO_EXTENSION));
        $mimeMap = ['pdf' => 'application/pdf', 'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'webp' => 'image/webp'];
        send_secure_download_headers($mimeMap[$ext] ?? 'application/octet-stream', basename($filePath), (int)filesize($filePath));
        readfile($filePath);
        exit;
    }

    // استرجاع بيانات KYC حسب الصلاحيات
    $kycWhere = '1=1';
    $kycParams = [];
    if ($role === 'project_owner') {
        $kycWhere = 'k.user_id = ?';
        $kycParams[] = (int)$user['id'];
    } elseif ($role === 'analyst') {
        $kycWhere = 'k.user_id IN (SELECT fr.user_id FROM funding_requests fr WHERE fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL)';
        $kycParams[] = (int)$user['id'];
    } elseif ($role === 'entity_rep') {
        $kycWhere = 'k.user_id IN (SELECT fr.user_id FROM funding_requests fr WHERE fr.financing_entity_id = ?)';
        $kycParams[] = (int)($user['financing_entity_id'] ?? 0);
    }

    $kycStmt = $pdo->prepare(
        "SELECT k.*, u.full_name, u.email, u.phone, u.national_id, u.city
         FROM customer_kyc k
         INNER JOIN users u ON u.id = k.user_id
         WHERE $kycWhere
         ORDER BY k.id DESC"
    );
    $kycStmt->execute($kycParams);
    $kycList = [];
    foreach ($kycStmt->fetchAll() as $row) {
        $isOwn = ((int)$row['user_id'] === (int)$user['id']);
        $row['iban_masked'] = mask_sensitive_value($row['iban']);
        $row['account_masked'] = mask_sensitive_value($row['account_number']);
        $row['national_id_masked'] = mask_sensitive_value($row['national_id']);
        if (!$isOwn && $role !== 'admin') {
            $row['iban'] = $row['iban_masked'];
            $row['account_number'] = $row['account_masked'];
            $row['national_id'] = $row['national_id_masked'];
        }
        $kycList[] = $row;
    }

    // استرجاع المستندات القانونية للمشروعات
    $kybWhere = '1=1';
    $kybParams = [];
    if ($role === 'project_owner') {
        $kybWhere = 'p.user_id = ?';
        $kybParams[] = (int)$user['id'];
    } elseif ($role === 'analyst') {
        $kybWhere = 'p.id IN (SELECT fr.project_id FROM funding_requests fr WHERE fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL)';
        $kybParams[] = (int)$user['id'];
    } elseif ($role === 'entity_rep') {
        $kybWhere = 'p.id IN (SELECT fr.project_id FROM funding_requests fr WHERE fr.financing_entity_id = ?)';
        $kybParams[] = (int)($user['financing_entity_id'] ?? 0);
    }

    $kybStmt = $pdo->prepare(
        "SELECT d.*, p.name AS project_name, p.user_id AS owner_id, u.full_name AS owner_name
         FROM project_legal_docs d
         INNER JOIN projects p ON p.id = d.project_id
         INNER JOIN users u ON u.id = p.user_id
         WHERE $kybWhere
         ORDER BY d.id DESC"
    );
    $kybStmt->execute($kybParams);
    $legalDocs = $kybStmt->fetchAll();

    // المشروعات المتاحة لإضافة المستندات القانونية
    $projects = [];
    if ($role === 'project_owner') {
        $pStmt = $pdo->prepare('SELECT id, name FROM projects WHERE user_id = ? ORDER BY name ASC');
        $pStmt->execute([(int)$user['id']]);
        $projects = $pStmt->fetchAll();
    } elseif ($role === 'admin') {
        $projects = $pdo->query('SELECT id, name FROM projects ORDER BY name ASC')->fetchAll();
    }

    json_response([
        'success'    => true,
        'kyc_list'   => $kycList,
        'legal_docs' => $legalDocs,
        'projects'   => $projects,
    ]);
}

$input = get_json_input();
$action = clean_string($input['action'] ?? '', 40);

if ($method === 'POST' && $action === 'save_kyc') {
    if (!in_array($role, ['admin', 'project_owner'], true)) {
        json_response(['success' => false, 'message' => 'تحديث ملف الهوية والبيانات البنكية متاح لصاحب المشروع أو المدير.'], 403);
    }

    $targetUserId = ($role === 'admin' && !empty($input['user_id'])) ? (int)$input['user_id'] : (int)$user['id'];
    $idExpiry = validate_date($input['national_id_expiry'] ?? null);
    $fullAddress = clean_string($input['full_address'] ?? '', 255);
    $bankName = clean_string($input['bank_name'] ?? '', 140);
    $accountHolder = clean_string($input['bank_account_holder'] ?? '', 160);
    $iban = strtoupper(preg_replace('/\s+/', '', clean_string($input['iban'] ?? '', 64)));
    $accountNumber = clean_string($input['account_number'] ?? '', 64);
    $consent = !empty($input['legal_consent']) ? 1 : 0;

    if ($fullAddress === '' || $bankName === '' || $accountHolder === '' || $iban === '') {
        json_response(['success' => false, 'message' => 'يرجى استيفاء العنوان المطابق للبطاقة واسم البنك واسم صاحب الحساب ورقم IBAN.'], 422);
    }
    if (!$consent) {
        json_response(['success' => false, 'message' => 'يجب الموافقة على الإقرار القانوني والشروط وسياسة الخصوصية لحفظ الملف.'], 422);
    }

    try {
        $frontFile = save_compliance_upload($input['id_front_base64'] ?? null, $input['id_front_name'] ?? null, $kycDir, 'id_front_' . $targetUserId);
        $backFile = save_compliance_upload($input['id_back_base64'] ?? null, $input['id_back_name'] ?? null, $kycDir, 'id_back_' . $targetUserId);
    } catch (InvalidArgumentException $e) {
        json_response(['success' => false, 'message' => $e->getMessage()], 422);
    }

    $existsStmt = $pdo->prepare('SELECT * FROM customer_kyc WHERE user_id = ? LIMIT 1');
    $existsStmt->execute([$targetUserId]);
    $existing = $existsStmt->fetch();
    $ip = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    $now = date('Y-m-d H:i:s');

    if ($existing) {
        $newFront = $frontFile ?: $existing['id_front_file'];
        $newBack = $backFile ?: $existing['id_back_file'];
        $upd = $pdo->prepare(
            "UPDATE customer_kyc
             SET national_id_expiry=?, full_address=?, bank_name=?, bank_account_holder=?, iban=?, account_number=?,
                 id_front_file=?, id_back_file=?, legal_consent=?, consent_at=?, consent_ip=?, verification_status='pending'
             WHERE user_id=?"
        );
        $upd->execute([$idExpiry, $fullAddress, $bankName, $accountHolder, $iban, $accountNumber ?: null, $newFront, $newBack, $consent, $now, $ip, $targetUserId]);
        $kycId = (int)$existing['id'];
    } else {
        $ins = $pdo->prepare(
            "INSERT INTO customer_kyc
             (user_id, national_id_expiry, full_address, bank_name, bank_account_holder, iban, account_number,
              id_front_file, id_back_file, legal_consent, consent_at, consent_ip, verification_status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')"
        );
        $ins->execute([$targetUserId, $idExpiry, $fullAddress, $bankName, $accountHolder, $iban, $accountNumber ?: null, $frontFile, $backFile, $consent, $now, $ip]);
        $kycId = (int)$pdo->lastInsertId();
    }

    log_activity($pdo, (int)$user['id'], 'تحديث_ملف_KYC', 'customer_kyc', $kycId, "تحديث بيانات الهوية والبنك للمستخدم #{$targetUserId}");
    notify_role($pdo, 'admin', 'ملف تحقق عميل (KYC) بانتظار المراجعة', "قام {$user['full_name']} بتحديث بيانات الهوية والحساب البنكي.", 'kyc.php');
    json_response(['success' => true, 'message' => 'تم حفظ بيانات التحقق والبيانات البنكية والموافقة القانونية بنجاح.', 'id' => $kycId]);
}

if ($method === 'POST' && $action === 'save_legal') {
    if (!in_array($role, ['admin', 'project_owner'], true)) {
        json_response(['success' => false, 'message' => 'تحديث المستندات القانونية متاح لصاحب المشروع أو المدير.'], 403);
    }

    $projectId = (int)($input['project_id'] ?? 0);
    if ($projectId <= 0 || ($role === 'project_owner' && !can_access_project($pdo, $projectId, $user))) {
        json_response(['success' => false, 'message' => 'غير مصرح لك بتعديل المستندات القانونية لهذا المشروع.'], 403);
    }

    $legalForm = clean_string($input['legal_form'] ?? '', 120);
    $crNo = clean_string($input['commercial_register_no'] ?? '', 80);
    $crExpiry = validate_date($input['commercial_register_expiry'] ?? null);
    $taxNo = clean_string($input['tax_card_no'] ?? '', 80);
    $licenseNo = clean_string($input['license_no'] ?? '', 80);
    $premiseType = ($input['premise_type'] ?? 'leased') === 'owned' ? 'owned' : 'leased';
    $guaranteeType = clean_string($input['guarantee_type'] ?? 'كشف حساب بنكي وتدفقات نقدية', 140);
    $guaranteeDetails = clean_string($input['guarantee_details'] ?? '', 255);

    if ($legalForm === '' || $crNo === '' || $taxNo === '' || $guaranteeType === '') {
        json_response(['success' => false, 'message' => 'يرجى إدخال الشكل القانوني ورقم السجل التجاري والبطاقة الضريبية ونوع ضمان السداد.'], 422);
    }

    $existsStmt = $pdo->prepare('SELECT * FROM project_legal_docs WHERE project_id = ? LIMIT 1');
    $existsStmt->execute([$projectId]);
    $existing = $existsStmt->fetch();

    // التحقق من توفر المستندات الإلزامية قبل كتابة أي ملفات على القرص لمنع الملفات اليتيمة
    $hasCr = (!empty($input['cr_base64']) && !empty($input['cr_name'])) || !empty($existing['cr_document_file']);
    $hasTax = (!empty($input['tax_base64']) && !empty($input['tax_name'])) || !empty($existing['tax_document_file']);
    $hasIncome = (!empty($input['income_base64']) && !empty($input['income_name'])) || !empty($existing['monthly_income_proof_file']);
    $hasCapital = (!empty($input['capital_base64']) && !empty($input['capital_name'])) || !empty($existing['capital_proof_file']);

    $missingProofs = [];
    if (!$hasCr) $missingProofs[] = 'صورة السجل التجاري';
    if (!$hasTax) $missingProofs[] = 'صورة البطاقة/السجل الضريبي';
    if (!$hasIncome) $missingProofs[] = 'مستند إثبات الدخل الشهري (كشف حساب/قوائم مالية)';
    if (!$hasCapital) $missingProofs[] = 'مستند إثبات رأس المال والأصول';
    if ($missingProofs) {
        json_response([
            'success' => false,
            'message' => 'لضمان السداد، يجب إرفاق المستندات الإلزامية التالية: ' . implode('، ', $missingProofs) . '.',
        ], 422);
    }

    $uploadedNow = [];
    try {
        $crFile = save_compliance_upload($input['cr_base64'] ?? null, $input['cr_name'] ?? null, $kybDir, 'cr_' . $projectId);
        if ($crFile) $uploadedNow[] = $crFile;
        $taxFile = save_compliance_upload($input['tax_base64'] ?? null, $input['tax_name'] ?? null, $kybDir, 'tax_' . $projectId);
        if ($taxFile) $uploadedNow[] = $taxFile;
        $taxReturnFile = save_compliance_upload($input['tax_return_base64'] ?? null, $input['tax_return_name'] ?? null, $kybDir, 'taxret_' . $projectId);
        if ($taxReturnFile) $uploadedNow[] = $taxReturnFile;
        $incomeFile = save_compliance_upload($input['income_base64'] ?? null, $input['income_name'] ?? null, $kybDir, 'income_' . $projectId);
        if ($incomeFile) $uploadedNow[] = $incomeFile;
        $capitalFile = save_compliance_upload($input['capital_base64'] ?? null, $input['capital_name'] ?? null, $kybDir, 'capital_' . $projectId);
        if ($capitalFile) $uploadedNow[] = $capitalFile;
        $licFile = save_compliance_upload($input['license_base64'] ?? null, $input['license_name'] ?? null, $kybDir, 'lic_' . $projectId);
        if ($licFile) $uploadedNow[] = $licFile;
        $guaranteeFile = save_compliance_upload($input['guarantee_base64'] ?? null, $input['guarantee_name'] ?? null, $kybDir, 'guar_' . $projectId);
        if ($guaranteeFile) $uploadedNow[] = $guaranteeFile;
    } catch (InvalidArgumentException $e) {
        foreach ($uploadedNow as $tmpName) {
            @unlink($kybDir . DIRECTORY_SEPARATOR . basename($tmpName));
        }
        json_response(['success' => false, 'message' => $e->getMessage()], 422);
    }

    $finalCr = $crFile ?: ($existing['cr_document_file'] ?? null);
    $finalTax = $taxFile ?: ($existing['tax_document_file'] ?? null);
    $finalTaxRet = $taxReturnFile ?: ($existing['tax_return_file'] ?? null);
    $finalIncome = $incomeFile ?: ($existing['monthly_income_proof_file'] ?? null);
    $finalCapital = $capitalFile ?: ($existing['capital_proof_file'] ?? null);
    $finalLic = $licFile ?: ($existing['license_document_file'] ?? null);
    $finalGuar = $guaranteeFile ?: ($existing['guarantee_document_file'] ?? null);

    if ($existing) {
        $upd = $pdo->prepare(
            "UPDATE project_legal_docs
             SET legal_form=?, commercial_register_no=?, commercial_register_expiry=?, tax_card_no=?, license_no=?,
                 premise_type=?, guarantee_type=?, guarantee_details=?,
                 cr_document_file=?, tax_document_file=?, tax_return_file=?, monthly_income_proof_file=?,
                 capital_proof_file=?, license_document_file=?, guarantee_document_file=?, verification_status='pending'
             WHERE project_id=?"
        );
        $upd->execute([
            $legalForm, $crNo, $crExpiry, $taxNo, $licenseNo ?: null, $premiseType,
            $guaranteeType, $guaranteeDetails ?: null,
            $finalCr, $finalTax, $finalTaxRet, $finalIncome, $finalCapital, $finalLic, $finalGuar,
            $projectId,
        ]);
        $docId = (int)$existing['id'];
    } else {
        $ins = $pdo->prepare(
            "INSERT INTO project_legal_docs
             (project_id, legal_form, commercial_register_no, commercial_register_expiry, tax_card_no, license_no,
              premise_type, guarantee_type, guarantee_details,
              cr_document_file, tax_document_file, tax_return_file, monthly_income_proof_file, capital_proof_file,
              license_document_file, guarantee_document_file, verification_status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')"
        );
        $ins->execute([
            $projectId, $legalForm, $crNo, $crExpiry, $taxNo, $licenseNo ?: null, $premiseType,
            $guaranteeType, $guaranteeDetails ?: null,
            $finalCr, $finalTax, $finalTaxRet, $finalIncome, $finalCapital, $finalLic, $finalGuar,
        ]);
        $docId = (int)$pdo->lastInsertId();
    }

    log_activity($pdo, (int)$user['id'], 'تحديث_مستندات_KYB', 'project_legal_docs', $docId, "تحديث السجل التجاري والبطاقة الضريبية للمشروع #{$projectId}");
    notify_role($pdo, 'admin', 'مستندات قانونية لمشروع (KYB) بانتظار المراجعة', "تم تحديث المستندات القانونية للمشروع رقم #{$projectId}.", 'kyc.php');
    json_response(['success' => true, 'message' => 'تم حفظ المستندات القانونية للمشروع بنجاح.', 'id' => $docId]);
}

if ($method === 'PUT' && in_array($action, ['review_kyc', 'review_legal'], true)) {
    if (!in_array($role, ['admin', 'analyst'], true)) {
        json_response(['success' => false, 'message' => 'مراجعة واعتماد المستندات القانونية مقتصرة على مدير النظام أو المحلل.'], 403);
    }

    $id = (int)($input['id'] ?? 0);
    $status = clean_string($input['verification_status'] ?? '', 30);
    $notes = clean_string($input['reviewer_notes'] ?? '', 2000);

    if (!in_array($status, array_keys(get_kyc_status_labels()), true)) {
        json_response(['success' => false, 'message' => 'حالة التحقق غير صالحة.'], 422);
    }

    if ($action === 'review_kyc') {
        $stmt = $pdo->prepare('SELECT user_id FROM customer_kyc WHERE id = ? LIMIT 1');
        $stmt->execute([$id]);
        $targetUserId = $stmt->fetchColumn();
        if (!$targetUserId) {
            json_response(['success' => false, 'message' => 'ملف العميل غير موجود.'], 404);
        }
        if (!can_access_kyc_user($pdo, (int)$targetUserId, $user)) {
            json_response(['success' => false, 'message' => 'غير مصرح لك بمراجعة ملف عميل خارج نطاق الطلبات المسندة إليك.'], 403);
        }
        $pdo->prepare('UPDATE customer_kyc SET verification_status=?, reviewer_notes=?, reviewed_by=?, reviewed_at=NOW() WHERE id=?')
            ->execute([$status, $notes ?: null, (int)$user['id'], $id]);
        create_notification($pdo, (int)$targetUserId, 'تحديث حالة التحقق الشخصي والبنكي (KYC)', 'حالة ملفك الآن: ' . (get_kyc_status_labels()[$status] ?? $status), 'kyc.php');
        log_activity($pdo, (int)$user['id'], 'مراجعة_KYC', 'customer_kyc', $id, "حالة التحقق: {$status}");
        json_response(['success' => true, 'message' => 'تم تحديث حالة التحقق من العميل بنجاح.']);
    }

    $stmt = $pdo->prepare('SELECT d.project_id, p.user_id FROM project_legal_docs d INNER JOIN projects p ON p.id = d.project_id WHERE d.id = ? LIMIT 1');
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    if (!$row) {
        json_response(['success' => false, 'message' => 'ملف المشروع القانوني غير موجود.'], 404);
    }
    if (!can_access_project($pdo, (int)$row['project_id'], $user)) {
        json_response(['success' => false, 'message' => 'غير مصرح لك بمراجعة مستندات مشروع خارج نطاق صلاحياتك.'], 403);
    }
    $pdo->prepare('UPDATE project_legal_docs SET verification_status=?, reviewer_notes=?, reviewed_by=? WHERE id=?')
        ->execute([$status, $notes ?: null, (int)$user['id'], $id]);
    create_notification($pdo, (int)$row['user_id'], 'تحديث حالة المستندات القانونية للمشروع (KYB)', 'حالة المستندات القانونية الآن: ' . (get_kyc_status_labels()[$status] ?? $status), 'kyc.php');
    log_activity($pdo, (int)$user['id'], 'مراجعة_KYB', 'project_legal_docs', $id, "حالة التحقق: {$status}");
    json_response(['success' => true, 'message' => 'تم تحديث حالة المستندات القانونية للمشروع بنجاح.']);
}

json_response(['success' => false, 'message' => 'طلب غير مدعوم.'], 400);
