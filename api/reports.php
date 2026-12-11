<?php
/**
 * API التقارير المالية والإدارية + التصدير إلى Excel (CSV UTF-8 BOM)
 */

declare(strict_types=1);

require_once __DIR__ . '/../includes/auth.php';

$user = require_api_auth();
$pdo = get_db();
$role = $user['role'];

$type = clean_string($_GET['type'] ?? 'projects', 30);
$dateFrom = validate_date($_GET['date_from'] ?? null);
$dateTo = validate_date($_GET['date_to'] ?? null);
$status = clean_string($_GET['status'] ?? '', 40);
$sector = clean_string($_GET['sector'] ?? '', 120);
$entityId = !empty($_GET['entity_id']) ? (int)$_GET['entity_id'] : 0;
$export = clean_string($_GET['export'] ?? '', 20);

$rows = [];
$headers = [];
$reportTitle = '';

if ($type === 'projects') {
    $reportTitle = 'تقرير المشروعات الصغيرة والوضع المالي';
    $headers = ['م', 'اسم المشروع', 'صاحب المشروع', 'القطاع', 'الموقع', 'رأس المال', 'الإيرادات الشهرية', 'التكاليف الشهرية', 'صافي الربح', 'العاملين', 'الحالة'];
    $where = '1=1';
    $params = [];

    if ($role === 'project_owner') {
        $where .= ' AND p.user_id = ?';
        $params[] = (int)$user['id'];
    } elseif ($role === 'analyst') {
        $where .= ' AND p.id IN (SELECT fr.project_id FROM funding_requests fr WHERE fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL)';
        $params[] = (int)$user['id'];
    } elseif ($role === 'entity_rep') {
        $where .= ' AND p.id IN (SELECT fr.project_id FROM funding_requests fr WHERE fr.financing_entity_id = ?)';
        $params[] = (int)($user['financing_entity_id'] ?? 0);
    }

    if ($status !== '') {
        $where .= ' AND p.status = ?';
        $params[] = $status;
    }
    if ($sector !== '') {
        $where .= ' AND p.sector = ?';
        $params[] = $sector;
    }
    if ($dateFrom) {
        $where .= ' AND p.established_date >= ?';
        $params[] = $dateFrom;
    }
    if ($dateTo) {
        $where .= ' AND p.established_date <= ?';
        $params[] = $dateTo;
    }

    $stmt = $pdo->prepare(
        "SELECT p.id, p.name, u.full_name AS owner_name, p.sector, p.location,
                p.capital, p.revenues, p.costs, p.net_profit, p.employees_count, p.status
         FROM projects p
         INNER JOIN users u ON u.id = p.user_id
         WHERE $where ORDER BY p.id DESC"
    );
    $stmt->execute($params);
    $statusLabels = get_project_statuses();
    foreach ($stmt->fetchAll() as $r) {
        $rows[] = [
            $r['id'],
            $r['name'],
            $r['owner_name'],
            $r['sector'],
            $r['location'],
            number_format((float)$r['capital'], 2),
            number_format((float)$r['revenues'], 2),
            number_format((float)$r['costs'], 2),
            number_format((float)$r['net_profit'], 2),
            $r['employees_count'],
            $statusLabels[$r['status']] ?? $r['status'],
        ];
    }
} elseif ($type === 'requests') {
    $reportTitle = 'تقرير طلبات التمويل';
    $headers = ['رقم الطلب', 'المشروع', 'صاحب المشروع', 'جهة التمويل', 'المبلغ المطلوب', 'المدة (شهر)', 'تاريخ التقديم', 'المحلل', 'الحالة'];
    $where = '1=1';
    $params = [];

    if ($role === 'project_owner') {
        $where .= ' AND fr.user_id = ?';
        $params[] = (int)$user['id'];
    } elseif ($role === 'analyst') {
        $where .= ' AND (fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL)';
        $params[] = (int)$user['id'];
    } elseif ($role === 'entity_rep') {
        $where .= ' AND fr.financing_entity_id = ?';
        $params[] = (int)($user['financing_entity_id'] ?? 0);
    }

    if ($status !== '') {
        $where .= ' AND fr.status = ?';
        $params[] = $status;
    }
    if ($entityId > 0) {
        $where .= ' AND fr.financing_entity_id = ?';
        $params[] = $entityId;
    }
    if ($dateFrom) {
        $where .= ' AND fr.request_date >= ?';
        $params[] = $dateFrom;
    }
    if ($dateTo) {
        $where .= ' AND fr.request_date <= ?';
        $params[] = $dateTo;
    }

    $stmt = $pdo->prepare(
        "SELECT fr.request_code, p.name AS project_name, u.full_name AS owner_name,
                fe.name AS entity_name, fr.requested_amount, fr.repayment_months,
                fr.request_date, COALESCE(a.full_name, 'غير مسند') AS analyst_name, fr.status
         FROM funding_requests fr
         INNER JOIN projects p ON p.id = fr.project_id
         INNER JOIN users u ON u.id = fr.user_id
         INNER JOIN financing_entities fe ON fe.id = fr.financing_entity_id
         LEFT JOIN users a ON a.id = fr.assigned_analyst_id
         WHERE $where ORDER BY fr.request_date DESC, fr.id DESC"
    );
    $stmt->execute($params);
    $statusLabels = get_request_statuses();
    foreach ($stmt->fetchAll() as $r) {
        $rows[] = [
            $r['request_code'],
            $r['project_name'],
            $r['owner_name'],
            $r['entity_name'],
            number_format((float)$r['requested_amount'], 2),
            $r['repayment_months'],
            $r['request_date'],
            $r['analyst_name'],
            $statusLabels[$r['status']] ?? $r['status'],
        ];
    }
} elseif ($type === 'analyses') {
    $reportTitle = 'تقرير التحليل المالي والمخاطر (مؤشرات استرشادية)';
    $headers = ['رقم الطلب', 'المشروع', 'الإيرادات', 'المصروفات', 'صافي الربح', 'هامش الربح %', 'القسط المتوقع', 'نسبة الالتزامات %', 'المخاطر', 'التوصية', 'التاريخ'];
    $where = '1=1';
    $params = [];

    if ($role === 'project_owner') {
        $where .= ' AND fr.user_id = ? AND fa.visible_to_owner = 1';
        $params[] = (int)$user['id'];
    } elseif ($role === 'analyst') {
        $where .= ' AND (fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL OR fa.analyst_id = ?)';
        $params[] = (int)$user['id'];
        $params[] = (int)$user['id'];
    } elseif ($role === 'entity_rep') {
        $where .= ' AND fr.financing_entity_id = ?';
        $params[] = (int)($user['financing_entity_id'] ?? 0);
    }

    if ($dateFrom) {
        $where .= ' AND fa.analysis_date >= ?';
        $params[] = $dateFrom;
    }
    if ($dateTo) {
        $where .= ' AND fa.analysis_date <= ?';
        $params[] = $dateTo;
    }

    $stmt = $pdo->prepare(
        "SELECT fr.request_code, p.name AS project_name, fa.total_revenues, fa.total_expenses,
                fa.net_profit, fa.profit_margin, fa.expected_monthly_installment,
                fa.debt_to_income_ratio, fa.risk_level, fa.recommendation, fa.analysis_date
         FROM financial_analyses fa
         INNER JOIN funding_requests fr ON fr.id = fa.funding_request_id
         INNER JOIN projects p ON p.id = fr.project_id
         WHERE $where ORDER BY fa.analysis_date DESC, fa.id DESC"
    );
    $stmt->execute($params);
    $riskLabels = get_risk_labels();
    $recLabels = get_recommendation_labels();
    foreach ($stmt->fetchAll() as $r) {
        $rows[] = [
            $r['request_code'],
            $r['project_name'],
            number_format((float)$r['total_revenues'], 2),
            number_format((float)$r['total_expenses'], 2),
            number_format((float)$r['net_profit'], 2),
            $r['profit_margin'] . '%',
            number_format((float)$r['expected_monthly_installment'], 2),
            $r['debt_to_income_ratio'] . '%',
            $riskLabels[$r['risk_level']] ?? $r['risk_level'],
            $recLabels[$r['recommendation']] ?? $r['recommendation'],
            $r['analysis_date'],
        ];
    }
} else {
    $type = 'decisions';
    $reportTitle = 'تقرير قرارات التمويل الرسمية';
    $headers = ['رقم الطلب', 'المشروع', 'جهة التمويل', 'القرار', 'المبلغ المعتمد', 'المدة المعتمدة', 'العائد السنوي %', 'ممثل الجهة', 'تاريخ القرار'];
    $where = '1=1';
    $params = [];

    if ($role === 'project_owner') {
        $where .= ' AND fr.user_id = ?';
        $params[] = (int)$user['id'];
    } elseif ($role === 'analyst') {
        $where .= ' AND (fr.assigned_analyst_id = ? OR fr.assigned_analyst_id IS NULL)';
        $params[] = (int)$user['id'];
    } elseif ($role === 'entity_rep') {
        $where .= ' AND fd.financing_entity_id = ?';
        $params[] = (int)($user['financing_entity_id'] ?? 0);
    }

    if ($status !== '') {
        $where .= ' AND fd.decision = ?';
        $params[] = $status;
    }
    if ($dateFrom) {
        $where .= ' AND fd.decision_date >= ?';
        $params[] = $dateFrom;
    }
    if ($dateTo) {
        $where .= ' AND fd.decision_date <= ?';
        $params[] = $dateTo;
    }

    $stmt = $pdo->prepare(
        "SELECT fr.request_code, p.name AS project_name, fe.name AS entity_name,
                fd.decision, fd.approved_amount, fd.approved_months, fd.annual_rate_percent,
                u_rep.full_name AS rep_name, fd.decision_date
         FROM financing_decisions fd
         INNER JOIN funding_requests fr ON fr.id = fd.funding_request_id
         INNER JOIN projects p ON p.id = fr.project_id
         INNER JOIN financing_entities fe ON fe.id = fd.financing_entity_id
         INNER JOIN users u_rep ON u_rep.id = fd.entity_rep_id
         WHERE $where ORDER BY fd.decision_date DESC, fd.id DESC"
    );
    $stmt->execute($params);
    $decLabels = get_decision_labels();
    foreach ($stmt->fetchAll() as $r) {
        $rows[] = [
            $r['request_code'],
            $r['project_name'],
            $r['entity_name'],
            $decLabels[$r['decision']] ?? $r['decision'],
            number_format((float)$r['approved_amount'], 2),
            $r['approved_months'],
            $r['annual_rate_percent'] . '%',
            $r['rep_name'],
            $r['decision_date'],
        ];
    }
}

if ($export === 'excel') {
    log_activity($pdo, (int)$user['id'], 'تصدير_تقرير', 'reports', null, "تصدير تقرير {$type} بصيغة Excel (.xls)");
    header('Content-Type: application/vnd.ms-excel; charset=UTF-8');
    header('Content-Disposition: attachment; filename="report_' . $type . '_' . date('Ymd_His') . '.xls"');
    echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
    echo '<?mso-application progid="Excel.Sheet"?>' . "\n";
    echo '<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">';
    echo '<Styles>';
    echo '<Style ss:ID="Header"><Font ss:Bold="1" ss:Color="#FFFFFF" ss:Size="11"/><Interior ss:Color="#0F213B" ss:Pattern="Solid"/><Alignment ss:Horizontal="Right" ss:Vertical="Center"/></Style>';
    echo '<Style ss:ID="Cell"><Alignment ss:Horizontal="Right" ss:Vertical="Center"/></Style>';
    echo '</Styles>';
    echo '<Worksheet ss:Name="Report" ss:RightToLeft="1"><Table>';
    echo '<Row>';
    foreach ($headers as $h) {
        echo '<Cell ss:StyleID="Header"><Data ss:Type="String">' . e((string)$h) . '</Data></Cell>';
    }
    echo '</Row>';
    foreach ($rows as $row) {
        echo '<Row>';
        foreach ($row as $cell) {
            echo '<Cell ss:StyleID="Cell"><Data ss:Type="String">' . e((string)$cell) . '</Data></Cell>';
        }
        echo '</Row>';
    }
    echo '</Table></Worksheet></Workbook>';
    exit;
}

if ($export === 'csv') {
    log_activity($pdo, (int)$user['id'], 'تصدير_تقرير', 'reports', null, "تصدير تقرير {$type} بصيغة Excel/CSV");
    header('X-Content-Type-Options: nosniff');
    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="report_' . $type . '_' . date('Ymd_His') . '.csv"');
    $out = fopen('php://output', 'w');
    // UTF-8 BOM لفتح النص العربي بشكل سليم في Excel
    fwrite($out, "\xEF\xBB\xBF");
    fputcsv($out, array_map('sanitize_csv_cell', $headers));
    foreach ($rows as $row) {
        fputcsv($out, array_map('sanitize_csv_cell', $row));
    }
    fclose($out);
    exit;
}

json_response([
    'success' => true,
    'title'   => $reportTitle,
    'type'    => $type,
    'headers' => $headers,
    'rows'    => $rows,
    'count'   => count($rows),
]);
