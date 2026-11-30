<?php
declare(strict_types=1);

namespace Cremation;

/**
 * 审计:访问拒绝、审批动作、杂散跳转全部留痕。
 * 绝不写入 POST 体、身份证号等 PII,只记录路由、动作、主体。
 */
final class Audit
{
    public static function log(string $action, array $meta = []): void
    {
        $actor = Security::currentUser()?->login ?? 'anonymous';
        $stmt = Db::pdo()->prepare(
            'INSERT INTO audit_log(created_at, actor, action, meta, ip)
             VALUES (:t, :a, :act, :m, :ip)'
        );
        $stmt->execute([
            ':t' => now_ts(),
            ':a' => $actor,
            ':act' => $action,
            ':m' => json_encode($meta, JSON_UNESCAPED_UNICODE),
            ':ip' => self::ip(),
        ]);
    }

    /** 仅测试/后台排障使用,业务页面不允许直接展示审计明细给低权限用户 */
    public static function recent(int $limit = 50): array
    {
        $stmt = Db::pdo()->prepare(
            'SELECT * FROM audit_log ORDER BY id DESC LIMIT :n'
        );
        $stmt->bindValue(':n', $limit, \PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll();
    }

    private static function ip(): string
    {
        // 不盲信 X-Forwarded-For;演示环境直连,生产应在可信反代处覆盖此函数
        return (string)($_SERVER['REMOTE_ADDR'] ?? 'cli');
    }
}
