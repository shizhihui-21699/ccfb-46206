<?php
declare(strict_types=1);

use Cremation\ApprovalService;

// 路由已强制 Perm::CASE_APPROVE + CSRF;服务层内部还会再查一次权限(纵深防御)
$id = (int)($_POST['case_id'] ?? 0);
$reason = trim((string)($_POST['reason'] ?? ''));
if ($id <= 0 || $reason === '') {
    // 业务校验失败统一走 DomainException -> 中央异常处理 -> 409
    throw new DomainException('审批单 ID 与审批意见均不能为空');
}

$service = new ApprovalService($id, $reason);
$service->approve();

header('Location: ?r=case&id=' . $id . '&msg=ok');
exit;
