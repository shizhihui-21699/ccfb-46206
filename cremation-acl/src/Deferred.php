<?php
declare(strict_types=1);

namespace Cremation;

/**
 * 难点3 + 难点4 的答案:"先把响应发给客户端,再继续在后台干活"的唯一安全姿势。
 *
 * 错误写法(旧后台):
 *   fastcgi_finish_request();
 *   approveCremation();          // 匿名请求也会跑到这里
 *
 * 正确姿势 —— 两道闸:
 *   1. 入队时就鉴权:匿名/越权请求连任务都挂不上;
 *   2. 关闭阶段执行前再校验 runStateHealthy():致命错误、被拒请求一律不执行。
 *
 * 另外,客户端断开(connection_aborted)与是否授权毫无关系,
 * 本类全程不读取连接状态 —— 鉴权边界只取决于身份与权限。
 */
final class Deferred
{
    /** @var list<array{perm: string, job: object}> */
    private static array $jobs = [];
    private static bool $registered = false;

    public static function afterResponse(string $requiredPerm, callable $job): void
    {
        // 第一道闸:入队即鉴权。失败会直接 deny()+exit,任务不会被记录。
        Security::requirePermission($requiredPerm);

        self::$jobs[] = ['perm' => $requiredPerm, 'job' => \Closure::fromCallable($job)];

        if (!self::$registered) {
            self::$registered = true;
            // 在哨兵之后注册 => 先于哨兵执行;哨兵不通过时 runStateHealthy() 为 false
            register_shutdown_function([self::class, 'runAll']);
        }
    }

    public static function runAll(): void
    {
        // 第二道闸:关闭阶段复核。被拒请求/致命错误在这里被整体跳过。
        if (!Security::runStateHealthy()) {
            return;
        }
        foreach (self::$jobs as $entry) {
            if (!Security::isGranted($entry['perm'])) {
                continue; // 双保险:权限在本请求生命周期内被回收时同样不执行
            }
            try {
                ($entry['job'])();
            } catch (\Throwable $ex) {
                error_log('[deferred job failed] ' . $ex->getMessage());
            }
        }
        self::$jobs = [];
    }

    /**
     * 安全的"先结束请求再继续执行":只有授权请求才允许调用,
     * 且调用点之后不得再做任何依赖响应通道的事。
     */
    public static function finishRequest(): void
    {
        if (!Security::runStateHealthy()) {
            return;
        }
        if (function_exists('fastcgi_finish_request')) {
            fastcgi_finish_request();
        } else {
            // 内置服务器/非 FPM 环境:尽力 flush 后继续,行为与 FPM 等价
            if (function_exists('ignore_user_abort')) {
                ignore_user_abort(true);
            }
        }
    }

    /** 测试用:当前排队任务数 */
    public static function queuedCount(): int
    {
        return count(self::$jobs);
    }
}
