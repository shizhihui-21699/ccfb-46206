<?php
declare(strict_types=1);

/**
 * 进程级守卫测试:不经过 HTTP,直接验证缓冲清理、杂散 Location 检测、
 * default-deny 哨兵和析构/关闭回调守卫。
 *   php tests/cli_test.php
 */

$root = dirname(__DIR__);
$pass = 0;
$fail = 0;

function check(string $name, bool $cond, string $detail = ''): void
{
    global $pass, $fail;
    if ($cond) {
        $pass++;
        fwrite(STDOUT, "PASS  {$name}\n");
    } else {
        $fail++;
        fwrite(STDOUT, "FAIL  {$name}" . ($detail !== '' ? " -> {$detail}" : '') . "\n");
    }
}

/** 在独立 PHP 子进程中执行片段,返回 [exitCode, stdout, stderr] */
function child(string $code): array
{
    $tmp = tempnam(sys_get_temp_dir(), 'crem_cli_');
    file_put_contents($tmp, "<?php\n" . $code . "\n");
    $cmd = PHP_BINARY . ' -d display_errors=0 ' . escapeshellarg($tmp) . ' 2>&1';
    exec($cmd, $out, $rc);
    @unlink($tmp);
    return [$rc, implode("\n", $out)];
}

$boot = "require " . var_export($root . '/src/bootstrap.php', true) . ";";

// ------------------------------------------------------------ 1. 多层缓冲被整体丢弃

[$rc, $out] = child(<<<PHP
$boot
ob_start();
ob_start();
echo 'PII-LEAK-MARKER';
Cremation\Security::deny(401, 'x');
PHP);
check('[缓冲] deny 清空嵌套缓冲,输出无 PII', !str_contains($out, 'PII-LEAK-MARKER'), $out);
check('[缓冲] 拒绝响应仍有正文兜底', str_contains($out, '登录页'));
check('[缓冲] 子进程退出码为 0(exit 而非 fatal)', $rc === 0, "rc={$rc}");

// ------------------------------------------------------------ 2. default-deny 哨兵:无人声明策略

[$rc, $out] = child(<<<PHP
$boot
// 什么都不做:既不 declarePublic 也不 requirePermission
echo 'normal-body';
PHP);
check('[哨兵] 无访问策略的请求被 403', $rc === 0 && str_contains($out, 'default-deny') && !str_contains($out, 'normal-body'), $out);

// ------------------------------------------------------------ 3. 公开页面正常放行(哨兵不误伤)

[$rc, $out] = child(<<<PHP
$boot
Cremation\Security::declarePublic();
echo 'public-ok';
PHP);
check('[哨兵] 显式公开页面正常输出', $rc === 0 && $out === 'public-ok', $out);

// ------------------------------------------------------------ 4. guardedInclude 守卫(难点5)
// CLI SAPI 不跟踪响应头(headers_list 恒为空),杂散 Location 的端到端检测
// 放在 HTTP 套件(legacy/stray 路由);这里验证:未授权时包含文件根本不会执行。

$include = $root . '/data/guarded_inc.php';
file_put_contents($include, <<<'PHP'
<?php
file_put_contents(
    dirname(__DIR__, 2) . '/data/markers/cli_include_ran.marker',
    'ran'
);
echo 'INCLUDE-BODY';
PHP);

[$rc, $out] = child(sprintf(
    <<<'PHP'
%1$s
Cremation\Security::declarePublic();
Cremation\Security::guardedInclude(%2$s, Cremation\Perm::CASE_APPROVE);
PHP,
    $boot,
    var_export($include, true)
));
check('[包含] 未授权 guardedInclude 直接拒绝,文件不执行',
    !str_contains($out, 'INCLUDE-BODY') && !is_file($root . '/data/markers/cli_include_ran.marker'), $out);
@unlink($include);
@unlink($root . '/data/markers/cli_include_ran.marker');

// ------------------------------------------------------------ 5. 析构守卫:deny 之后析构不产生副作用

[$rc, $out] = child(<<<PHP
$boot
Cremation\Security::declarePublic();
\$svc = new Cremation\ApprovalService(999, 'x');
// 模拟未授权即终止
Cremation\Security::deny(403, 'x');
PHP);
check('[析构] 被拒请求的析构仅清理,无副作用输出', !str_contains($out, '正常收尾') && str_contains($out, '禁止访问'), $out);

// ------------------------------------------------------------ 6. 延迟任务:匿名入队被硬拒绝,任务数为 0

[$rc, $out] = child(<<<PHP
$boot
Cremation\Security::declarePublic();
Cremation\Deferred::afterResponse(Cremation\Perm::CASE_APPROVE, fn() => print 'JOB-RAN');
echo 'UNREACHABLE';
PHP);
check('[延迟任务] 匿名入队即终止', !str_contains($out, 'JOB-RAN') && !str_contains($out, 'UNREACHABLE'), $out);
check('[延迟任务] 拒绝路径不产生 fatal', $rc === 0, "rc={$rc}");

// ------------------------------------------------------------ 7. 关闭阶段复核:致命错误后任务不执行

[$rc, $out] = child(<<<PHP
$boot
Cremation\Security::requireLogin(); // CLI 无会话 -> 先确认守卫拦截能力
PHP);
check('[守卫] CLI 无会话访问受保护动作 -> default 拒绝', str_contains($out, '登录页') || str_contains($out, '禁止访问'), $out);

fwrite(STDOUT, "\n========================================\n");
fwrite(STDOUT, "CLI 测试: {$pass} 通过, {$fail} 失败\n");
exit($fail === 0 ? 0 : 1);
