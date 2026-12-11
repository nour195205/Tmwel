<?php
/**
 * API قرارات التمويل الرسمية (إصدار ومتابعة قرارات جهات التمويل)
 */

declare(strict_types=1);

require_once __DIR__ . '/../includes/auth.php';

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
require_api_csrf();

$user = require_api_auth();
$pdo = get_db();
$role = $user['role'];

if ($method === 'GET') {
    $where = '1=1';
    $params = [];

    if ($role === 'project_owner') {
        $where = 'fr.user_id = ?';
        $params[] = (int)$user['id'];
    } elseif ($role === 'analyst') {
        $where = '(fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL)';
        $params[] = (int)$user['id'];
    } elseif ($role === 'entity_rep') {
        $where = 'fd.financing_entity_id = ?';
        $params[] = (int)($user['financing_entity_id'] ?? 0);
    }

    $stmt = $pdo->prepare(
        "SELECT fd.*, fr.request_code, fr.requested_amount, fr.repayment_months,
                p.name AS project_name, fe.name AS entity_name,
                u_owner.full_name AS owner_name, u_rep.full_name AS rep_name,
                fa.risk_level, fa.recommendation, fa.repayment_capacity_score
         FROM financing_decisions fd
         INNER JOIN funding_requests fr ON fr.id = fd.funding_request_id
         INNER JOIN projects p ON p.id = fr.project_id
         INNER JOIN financing_entities fe ON fe.id = fd.financing_entity_id
         INNER JOIN users u_owner ON u_owner.id = fr.user_id
         INNER JOIN users u_rep ON u_rep.id = fd.entity_rep_id
         LEFT JOIN financial_analyses fa ON fa.funding_request_id = fr.id
         WHERE $where
         ORDER BY fd.decision_date DESC, fd.id DESC"
    );
    $stmt->execute($params);
    $decisions = $stmt->fetchAll();

    // الطلبات الجاهزة لاتخاذ قرار (تم تحليلها أو قيد الدراسة)
    $readyRequests = [];
    if (in_array($role, ['admin', 'entity_rep'], true)) {
        $rWhere = $role === 'entity_rep'
            ? "fr.financing_entity_id = ? AND fr.status != 'cancelled'"
            : "fr.status != 'cancelled'";
        $rParams = $role === 'entity_rep' ? [(int)($user['financing_entity_id'] ?? 0)] : [];

        $rStmt = $pdo->prepare(
            "SELECT fr.id, fr.request_code, fr.requested_amount, fr.repayment_months, fr.status,
                    fr.financing_entity_id, p.name AS project_name, fe.name AS entity_name,
                    fe.annual_rate_percent AS entity_rate, u.full_name AS owner_name,
                    fa.recommendation, fa.risk_level, fa.repayment_capacity_score, fa.expected_monthly_installment
             FROM funding_requests fr
             INNER JOIN projects p ON p.id = fr.project_id
             INNER JOIN financing_entities fe ON fe.id = fr.financing_entity_id
             INNER JOIN users u ON u.id = fr.user_id
             LEFT JOIN financial_analyses fa ON fa.funding_request_id = fr.id
             WHERE $rWhere
             ORDER BY fr.id DESC"
        );
        $rStmt->execute($rParams);
        $readyRequests = $rStmt->fetchAll();
    }

    json_response([
        'success'        => true,
        'decisions'      => $decisions,
        'ready_requests' => $readyRequests,
    ]);
}

if (!in_array($role, ['admin', 'entity_rep'], true)) {
    json_response(['success' => false, 'message' => 'إصدار قرارات التمويل الرسمية مقتصر على ممثل جهة التمويل أو مدير النظام فقط.'], 403);
}

$input = get_json_input();

if ($method === 'POST' || $method === 'PUT') {
    $requestId = (int)($input['funding_request_id'] ?? 0);
    $req = fetch_authorized_request($pdo, $requestId, $user);
    if (!$req) {
        json_response(['success' => false, 'message' => 'طلب التمويل غير موجود أو غير تابع لجهة التمويل الخاصة بك.'], 404);
    }

    if ($role === 'entity_rep' && (int)$req['financing_entity_id'] !== (int)($user['financing_entity_id'] ?? 0)) {
        json_response(['success' => false, 'message' => 'غير مصرح لك بإصدار قرار لطلب مقدم لجهة تمويل أخرى.'], 403);
    }
    if ($req['status'] === 'cancelled') {
        json_response(['success' => false, 'message' => 'لا يمكن إصدار قرار تمويل على طلب ملغى.'], 422);
    }

    $decision = clean_string($input['decision'] ?? '', 30);
    if (!in_array($decision, array_keys(get_decision_labels()), true)) {
        json_response(['success' => false, 'message' => 'نوع القرار غير صالح.'], 422);
    }

    $approvedAmount = $decision === 'rejected' ? 0.0 : parse_decimal($input['approved_amount'] ?? $req['requested_amount']);
    $approvedMonths = $decision === 'rejected' ? 0 : (int)($input['approved_months'] ?? $req['repayment_months']);
    $annualRate = $decision === 'rejected' ? 0.0 : parse_decimal($input['annual_rate_percent'] ?? $req['entity_rate']);
    $decisionDate = validate_date($input['decision_date'] ?? date('Y-m-d')) ?? date('Y-m-d');
    $decisionNotes = clean_string($input['decision_notes'] ?? '', 3000);
    $conditionsText = clean_string($input['conditions_text'] ?? '', 2000);

    if ($decision !== 'rejected') {
        if ($approvedAmount <= 0 || $approvedAmount > 1000000000) {
            json_response(['success' => false, 'message' => 'يجب إدخال مبلغ تمويل معتمد صالح وأكبر من صفر في حالة الموافقة.'], 422);
        }
        if ($approvedMonths < 1 || $approvedMonths > 360) {
            json_response(['success' => false, 'message' => 'مدة السداد المعتمدة يجب أن تكون بين شهر واحد و 360 شهرًا.'], 422);
        }
        if ($annualRate < 0.0 || $annualRate > 100.0) {
            json_response(['success' => false, 'message' => 'معدل العائد السنوي يجب أن يكون بين 0% و 100%.'], 422);
        }
    }
    if ($decisionNotes === '') {
        json_response(['success' => false, 'message' => 'يرجى كتابة حيثيات وملاحظات القرار.'], 422);
    }

    $existsStmt = $pdo->prepare('SELECT * FROM financing_decisions WHERE funding_request_id = ? LIMIT 1');
    $existsStmt->execute([$requestId]);
    $existingDec = $existsStmt->fetch() ?: null;

    // إذا كانت هناك أقساط مسددة بالفعل، يُمنع تغيير الشروط المالية أو تحويل القرار إلى رفض
    $paidStmt = $pdo->prepare("SELECT COUNT(*) FROM loan_repayments WHERE funding_request_id = ? AND (paid_amount > 0 OR status IN ('paid', 'partial'))");
    $paidStmt->execute([$requestId]);
    $hasPaidInstallments = (int)$paidStmt->fetchColumn() > 0;

    if ($existingDec && $hasPaidInstallments) {
        $termsChanged = ($decision === 'rejected')
            || abs((float)$existingDec['approved_amount'] - $approvedAmount) > 0.01
            || (int)$existingDec['approved_months'] !== $approvedMonths
            || abs((float)$existingDec['annual_rate_percent'] - $annualRate) > 0.01;
        if ($termsChanged) {
            json_response(['success' => false, 'message' => 'لا يمكن تعديل الشروط المالية أو إلغاء قرار تمويل بعد بدء سداد الأقساط الفعلية.'], 409);
        }
    }

    $pdo->beginTransaction();
    try {
        if ($existingDec) {
            $upd = $pdo->prepare(
                'UPDATE financing_decisions
                 SET entity_rep_id=?, decision=?, approved_amount=?, approved_months=?, annual_rate_percent=?,
                     decision_date=?, decision_notes=?, conditions_text=?
                 WHERE id=?'
            );
            $upd->execute([
                (int)$user['id'], $decision, $approvedAmount, $approvedMonths, $annualRate,
                $decisionDate, $decisionNotes, $conditionsText ?: null, (int)$existingDec['id']
            ]);
            $decisionId = (int)$existingDec['id'];
        } else {
            $ins = $pdo->prepare(
                'INSERT INTO financing_decisions
                 (funding_request_id, entity_rep_id, financing_entity_id, decision, approved_amount, approved_months, annual_rate_percent, decision_date, decision_notes, conditions_text)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
            );
            $ins->execute([
                $requestId, (int)$user['id'], (int)$req['financing_entity_id'],
                $decision, $approvedAmount, $approvedMonths, $annualRate,
                $decisionDate, $decisionNotes, $conditionsText ?: null
            ]);
            $decisionId = (int)$pdo->lastInsertId();
        }

        // تحديث حالة طلب التمويل وحالة المشروع وجدول الأقساط بشكل متسق
        $pdo->prepare('UPDATE funding_requests SET status = ? WHERE id = ?')->execute([$decision, $requestId]);
        if ($decision === 'approved') {
            $pdo->prepare("UPDATE projects SET status = 'funded' WHERE id = ?")->execute([(int)$req['project_id']]);
        } elseif ($decision === 'rejected') {
            $otherFunded = $pdo->prepare("SELECT COUNT(*) FROM funding_requests WHERE project_id = ? AND id != ? AND status = 'approved'");
            $otherFunded->execute([(int)$req['project_id'], $requestId]);
            if ((int)$otherFunded->fetchColumn() === 0) {
                $pdo->prepare("UPDATE projects SET status = 'active' WHERE id = ? AND status = 'funded'")->execute([(int)$req['project_id']]);
            }
            if (!$hasPaidInstallments) {
                $pdo->prepare('DELETE FROM loan_repayments WHERE funding_request_id = ?')->execute([$requestId]);
            }
        }

        if (in_array($decision, ['approved', 'conditional'], true) && !$hasPaidInstallments) {
            $pdo->prepare('DELETE FROM loan_repayments WHERE funding_request_id = ?')->execute([$requestId]);
            $sched = calculate_amortization_schedule($approvedAmount, $annualRate, $approvedMonths);
            $baseDt = new DateTime($decisionDate ?: date('Y-m-d'));
            $repIns = $pdo->prepare(
                "INSERT INTO loan_repayments (funding_request_id, installment_number, due_date, due_amount, paid_amount, status, recorded_by)
                 VALUES (?, ?, ?, ?, 0.00, 'pending', ?)"
            );
            foreach ($sched as $sRow) {
                $dueDt = (clone $baseDt)->modify('+' . (int)$sRow['month'] . ' month')->format('Y-m-d');
                $repIns->execute([$requestId, (int)$sRow['month'], $dueDt, $sRow['installment'], (int)$user['id']]);
            }
        }

        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        json_response(['success' => false, 'message' => 'تعذر تسجيل قرار التمويل، يرجى المحاولة مجددًا.'], 500);
    }

    log_activity($pdo, (int)$user['id'], 'إصدار_قرار_تمويل', 'financing_decisions', $decisionId, "قرار {$decision} للطلب {$req['request_code']}");
    $decMap = get_decision_labels();
    $decLabel = $decMap[$decision] ?? $decision;
    create_notification($pdo, (int)$req['user_id'], "صدر قرار التمويل للطلب {$req['request_code']}", "القرار الصادر من جهة التمويل: {$decLabel}.", "decisions.php");
    json_response(['success' => true, 'message' => 'تم تسجيل قرار التمويل الرسمي وتحديث حالة الطلب بنجاح.', 'id' => $decisionId]);
}

json_response(['success' => false, 'message' => 'طريقة الطلب غير مدعومة.'], 405);
