<?php
declare(strict_types=1);

namespace Cremation;

/**
 * 难点6 的对象级示范:析构函数会在 exit/deny 之后照常执行,
 * 因此任何有副作用的析构都必须先问 Security:"现在还安全吗?"
 */
final class ApprovalService
{
    private bool $committed = false;

    public function __construct(
        private readonly int $caseId,
        private readonly string $reason,
    ) {
    }

    /**
     * 真正的审批入口。控制器在调用前已经 requirePermission('case.approve'),
     * 这里再做一次服务层防御 —— 纵深防御,不依赖调用方记得检查。
     */
    public function approve(): void
    {
        Security::requirePermission(Perm::CASE_APPROVE);

        $pdo = Db::pdo();
        $stmt = $pdo->prepare('SELECT status FROM cremation_cases WHERE id = :id');
        $stmt->execute([':id' => $this->caseId]);
        $row = $stmt->fetch();
        if ($row === false) {
            throw new \DomainException('审批单不存在');
        }
        if ($row['status'] !== 'pending') {
            throw new \DomainException('该申请已是「' . $row['status'] . '」状态,不能重复审批');
        }

        $upd = $pdo->prepare(
            'UPDATE cremation_cases
                SET status = \'approved\', approver = :who,
                    approval_reason = :why, approved_at = :t
              WHERE id = :id AND status = \'pending\''
        );
        $upd->execute([
            ':who' => Security::currentUser()->login,
            ':why' => $this->reason,
            ':t' => now_ts(),
            ':id' => $this->caseId,
        ]);
        if ($upd->rowCount() !== 1) {
            throw new \DomainException('审批状态已被他人改变,请刷新后重试');
        }

        Audit::log('case.approve', [
            'case_id' => $this->caseId,
            'reason_len' => mb_strlen($this->reason), // 不记录原因全文,控制敏感面
        ]);
        $this->committed = true;
    }

    /**
     * 析构只做资源回收类清理;如果未来要在这里落库/发通知,
     * 必须像这样以 runStateHealthy() 为前提 —— 被 deny() 终止的请求不会触发副作用。
     */
    public function __destruct()
    {
        if (!$this->committed) {
            return;
        }
        if (!Security::runStateHealthy()) {
            error_log('[destructor guard] 跳过终止后副作用, case=' . $this->caseId);
            return;
        }
        // 授权路径下的正常收尾(演示:仅落一条调试日志)
        error_log('[destructor] 正常收尾, case=' . $this->caseId);
    }
}
