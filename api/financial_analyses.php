<?php
/**
 * API التحليل المالي (حساب المؤشرات والأقساط المتوقعة + حفظ تقييم المحلل)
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
        $where = 'fr.user_id = ? AND fa.visible_to_owner = 1';
        $params[] = (int)$user['id'];
    } elseif ($role === 'analyst') {
        $where = '(fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL OR fa.analyst_id = ?)';
        $params[] = (int)$user['id'];
        $params[] = (int)$user['id'];
    } elseif ($role === 'entity_rep') {
        $where = 'fr.financing_entity_id = ?';
        $params[] = (int)($user['financing_entity_id'] ?? 0);
    }

    $stmt = $pdo->prepare(
        "SELECT fa.*, fr.request_code, fr.requested_amount, fr.repayment_months, fr.status AS request_status,
                p.id AS project_id, p.name AS project_name, p.sector,
                fe.name AS entity_name, fe.annual_rate_percent AS entity_rate,
                u_owner.full_name AS owner_name, u_analyst.full_name AS analyst_name
         FROM financial_analyses fa
         INNER JOIN funding_requests fr ON fr.id = fa.funding_request_id
         INNER JOIN projects p ON p.id = fr.project_id
         INNER JOIN financing_entities fe ON fe.id = fr.financing_entity_id
         INNER JOIN users u_owner ON u_owner.id = fr.user_id
         INNER JOIN users u_analyst ON u_analyst.id = fa.analyst_id
         WHERE $where
         ORDER BY fa.analysis_date DESC, fa.id DESC"
    );
    $stmt->execute($params);
    $analyses = $stmt->fetchAll();

    // قائمة الطلبات المؤهلة للتحليل المالي (للمحلل والمدير)
    $requests = [];
    if (in_array($role, ['admin', 'analyst'], true)) {
        $reqWhere = $role === 'analyst'
            ? "(fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL) AND fr.status != 'cancelled'"
            : "fr.status != 'cancelled'";
        $reqParams = $role === 'analyst' ? [(int)$user['id']] : [];

        $rStmt = $pdo->prepare(
            "SELECT fr.id, fr.request_code, fr.requested_amount, fr.repayment_months, fr.status,
                    p.id AS project_id, p.name AS project_name, p.revenues AS project_revenues,
                    p.costs AS project_costs, p.capital AS project_capital,
                    fe.name AS entity_name, fe.annual_rate_percent AS entity_rate,
                    u.full_name AS owner_name,
                    COALESCE((SELECT SUM(e.amount) FROM expenses e WHERE e.project_id = p.id), 0) AS logged_expenses_total,
                    COALESCE((SELECT SUM(r.amount) FROM revenues r WHERE r.project_id = p.id), 0) AS logged_revenues_total,
                    (SELECT COUNT(*) FROM financial_analyses fa2 WHERE fa2.funding_request_id = fr.id) AS has_analysis
             FROM funding_requests fr
             INNER JOIN projects p ON p.id = fr.project_id
             INNER JOIN financing_entities fe ON fe.id = fr.financing_entity_id
             INNER JOIN users u ON u.id = fr.user_id
             WHERE $reqWhere
             ORDER BY fr.id DESC"
        );
        $rStmt->execute($reqParams);
        $requests = $rStmt->fetchAll();
    }

    json_response([
        'success'  => true,
        'analyses' => $analyses,
        'requests' => $requests,
    ]);
}

if (!in_array($role, ['admin', 'analyst'], true)) {
    json_response(['success' => false, 'message' => 'إجراء التحليل المالي وتسجيل التوصيات مقتصر على محلل التمويل أو مدير النظام فقط.'], 403);
}

$input = get_json_input();

if ($method === 'POST' && ($input['action'] ?? '') === 'preview') {
    $revenues = parse_decimal($input['total_revenues'] ?? 0);
    $expenses = parse_decimal($input['total_expenses'] ?? 0);
    $amount = parse_decimal($input['requested_amount'] ?? 0);
    $months = min(360, max(1, (int)($input['repayment_months'] ?? 12)));
    $annualRate = parse_decimal($input['assumed_annual_rate'] ?? DEFAULT_ANNUAL_RATE_PERCENT);
    $obligations = parse_decimal($input['existing_obligations'] ?? 0);

    if ($revenues < 0 || $expenses < 0 || $amount < 0 || $obligations < 0 || $annualRate < 0 || $annualRate > 100) {
        json_response(['success' => false, 'message' => 'القيم المالية المدخلة للمعاينة غير صالحة.'], 422);
    }

    $metrics = calculate_financial_metrics($revenues, $expenses, $amount, $months, $annualRate, $obligations);
    json_response(['success' => true, 'metrics' => $metrics]);
}

if ($method === 'POST' || $method === 'PUT') {
    $requestId = (int)($input['funding_request_id'] ?? 0);
    $req = fetch_authorized_request($pdo, $requestId, $user);
    if (!$req) {
        json_response(['success' => false, 'message' => 'طلب التمويل غير موجود أو غير مسند إليك.'], 404);
    }
    if (in_array($req['status'], ['approved', 'conditional', 'rejected', 'cancelled'], true)) {
        json_response(['success' => false, 'message' => 'لا يمكن تعديل التحليل المالي لطلب صدر بشأنه قرار نهائي أو تم إلغاؤه.'], 422);
    }

    $totalRevenues = parse_decimal($input['total_revenues'] ?? $req['project_revenues']);
    $totalExpenses = parse_decimal($input['total_expenses'] ?? $req['project_costs']);
    $existingObligations = parse_decimal($input['existing_obligations'] ?? 0);
    $annualRate = parse_decimal($input['assumed_annual_rate'] ?? $req['entity_rate']);
    $analysisDate = validate_date($input['analysis_date'] ?? date('Y-m-d')) ?? date('Y-m-d');
    $analystNotes = clean_string($input['analyst_notes'] ?? '', 3000);
    $visibleToOwner = !empty($input['visible_to_owner']) ? 1 : 0;

    if ($totalRevenues < 0 || $totalExpenses < 0 || $existingObligations < 0 || $annualRate < 0 || $annualRate > 100) {
        json_response(['success' => false, 'message' => 'القيم المالية المدخلة غير صالحة (يجب أن تكون غير سالبة ومعدل العائد بين 0% و 100%).'], 422);
    }
    if ($analystNotes === '') {
        json_response(['success' => false, 'message' => 'يرجى كتابة توصية وملاحظات المحلل المالي.'], 422);
    }

    $metrics = calculate_financial_metrics(
        $totalRevenues,
        $totalExpenses,
        (float)$req['requested_amount'],
        (int)$req['repayment_months'],
        $annualRate,
        $existingObligations
    );

    // السماح للمحلل باعتماد التوصية/المخاطر المحسوبة أو تعديلها مهنيًا
    $score = isset($input['repayment_capacity_score']) && $input['repayment_capacity_score'] !== ''
        ? max(0, min(100, (int)$input['repayment_capacity_score']))
        : $metrics['repayment_capacity_score'];

    $capacityLevel = clean_string($input['repayment_capacity_level'] ?? $metrics['repayment_capacity_level'], 20);
    if (!in_array($capacityLevel, ['high', 'medium', 'low'], true)) {
        $capacityLevel = $metrics['repayment_capacity_level'];
    }

    $riskLevel = clean_string($input['risk_level'] ?? $metrics['risk_level'], 20);
    if (!in_array($riskLevel, ['low', 'medium', 'high'], true)) {
        $riskLevel = $metrics['risk_level'];
    }

    $recommendation = clean_string($input['recommendation'] ?? $metrics['suggested_recommendation'], 40);
    if (!in_array($recommendation, array_keys(get_recommendation_labels()), true)) {
        $recommendation = $metrics['suggested_recommendation'];
    }

    $existsStmt = $pdo->prepare('SELECT id FROM financial_analyses WHERE funding_request_id = ? LIMIT 1');
    $existsStmt->execute([$requestId]);
    $existingId = $existsStmt->fetchColumn();

    if ($existingId) {
        $upd = $pdo->prepare(
            'UPDATE financial_analyses
             SET analyst_id=?, total_revenues=?, total_expenses=?, net_profit=?, profit_margin=?,
                 existing_obligations=?, debt_to_income_ratio=?, repayment_capacity_score=?,
                 repayment_capacity_level=?, risk_level=?, expected_monthly_installment=?,
                 assumed_annual_rate=?, recommendation=?, analyst_notes=?, visible_to_owner=?, analysis_date=?
             WHERE id=?'
        );
        $upd->execute([
            (int)$user['id'],
            $metrics['total_revenues'],
            $metrics['total_expenses'],
            $metrics['net_profit'],
            $metrics['profit_margin'],
            $metrics['existing_obligations'],
            $metrics['debt_to_income_ratio'],
            $score,
            $capacityLevel,
            $riskLevel,
            $metrics['expected_monthly_installment'],
            $metrics['assumed_annual_rate'],
            $recommendation,
            $analystNotes,
            $visibleToOwner,
            $analysisDate,
            (int)$existingId,
        ]);
        $analysisId = (int)$existingId;
    } else {
        $ins = $pdo->prepare(
            'INSERT INTO financial_analyses
             (funding_request_id, analyst_id, total_revenues, total_expenses, net_profit, profit_margin,
              existing_obligations, debt_to_income_ratio, repayment_capacity_score, repayment_capacity_level,
              risk_level, expected_monthly_installment, assumed_annual_rate, recommendation, analyst_notes,
              visible_to_owner, analysis_date)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        $ins->execute([
            $requestId,
            (int)$user['id'],
            $metrics['total_revenues'],
            $metrics['total_expenses'],
            $metrics['net_profit'],
            $metrics['profit_margin'],
            $metrics['existing_obligations'],
            $metrics['debt_to_income_ratio'],
            $score,
            $capacityLevel,
            $riskLevel,
            $metrics['expected_monthly_installment'],
            $metrics['assumed_annual_rate'],
            $recommendation,
            $analystNotes,
            $visibleToOwner,
            $analysisDate,
        ]);
        $analysisId = (int)$pdo->lastInsertId();
    }

    // تحديث حالة طلب التمويل إلى "تم التحليل المالي" وإسناده للمحلل إن لم يكن مسندًا
    if (in_array($req['status'], ['pending', 'under_study'], true)) {
        $pdo->prepare("UPDATE funding_requests SET status = 'analyzed', assigned_analyst_id = COALESCE(assigned_analyst_id, ?) WHERE id = ?")
            ->execute([(int)$user['id'], $requestId]);
    } elseif (empty($req['assigned_analyst_id'])) {
        $pdo->prepare('UPDATE funding_requests SET assigned_analyst_id = ? WHERE id = ?')
            ->execute([(int)$user['id'], $requestId]);
    }

    log_activity($pdo, (int)$user['id'], 'حفظ_تحليل_مالي', 'financial_analyses', $analysisId, "حفظ التحليل المالي للطلب {$req['request_code']}");
    if ($visibleToOwner) {
        create_notification($pdo, (int)$req['user_id'], "اكتمال التحليل المالي للطلب {$req['request_code']}", "يمكنك الآن الاطلاع على ملخص التحليل المالي المصرح به لطلبك.", "requests.php");
    }
    notify_role($pdo, 'entity_rep', "تحليل مالي جاهز للطلب {$req['request_code']}", "أنهى المحلل المالي دراسة الطلب وهو جاهز لمراجعة القرار.", "decisions.php?request_id={$requestId}", (int)$req['financing_entity_id']);
    json_response(['success' => true, 'message' => 'تم حفظ نتيجة التحليل المالي وتحديث حالة الطلب بنجاح.', 'id' => $analysisId, 'metrics' => $metrics]);
}

json_response(['success' => false, 'message' => 'طريقة الطلب غير مدعومة.'], 405);
