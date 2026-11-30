<?php
declare(strict_types=1);

/**
 * 端到端测试:启动内置服务器,用真实 HTTP 请求验证访问控制。
 *   php tests/http_test.php
 */

$root = dirname(__DIR__);
define('APP_ROOT', $root);
define('DATA_DIR', $root . '/data');
define('CONFIG_FILE', $root . '/config/app.php');
require $root . '/src/helpers.php';
$base = 'http://127.0.0.1:%d/index.php?r=%s';
$cookieJar = sys_get_temp_dir() . '/crem_acl_cookies_' . getmypid() . '.txt';
$port = 0;
$server = null;

function diag(string $msg): void
{
    fwrite(STDOUT, "  | " . $msg . "\n");
}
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

// ------------------------------------------------------------ 服务器生命周期

$startServer = static function () use (&$port, &$server, $root): void {
    for ($candidate = 18091; $candidate < 18130; $candidate++) {
        $log = $root . '/data/server.log';
        $cmd = sprintf(
            '%s -S 127.0.0.1:%d -t %s/public %s/public/router.php > %s 2>&1 & echo $!',
            PHP_BINARY,
            $candidate,
            escapeshellarg($root),
            escapeshellarg($root),
            escapeshellarg($log)
        );
        $pid = trim((string)shell_exec($cmd));
        usleep(400000);
        $alive = false;
        if ($pid !== '' && @fsockopen('127.0.0.1', $candidate, $errno, $errstr, 1) !== false) {
            $alive = true;
        }
        if ($alive) {
            $port = $candidate;
            $server = $pid;
            return;
        }
        if ($pid !== '') {
            exec('kill ' . escapeshellarg($pid) . ' 2>/dev/null');
        }
    }
    fwrite(STDERR, "无法启动测试服务器\n");
    exit(2);
};

$stopServer = static function () use (&$server): void {
    if ($server !== null) {
        exec('kill ' . escapeshellarg((string)$server) . ' 2>/dev/null');
    }
    @unlink($GLOBALS['cookieJar']);
};
register_shutdown_function($stopServer);

// ------------------------------------------------------------ 迷你 HTTP 客户端

/**
 * @return array{status:int, headers:array<string,string>, set_cookie:array<int,string>, body:string}
 */
function http(string $method, string $route, array $post = [], array $headers = [], bool $useCookie = true): array
{
    global $base, $port, $cookieJar;
    $url = sprintf($base, $port, $route);
    $hdr = ["Accept: */*"];
    foreach ($headers as $k => $v) {
        $hdr[] = "{$k}: {$v}";
    }
    $opts = ['http' => [
        'method' => $method,
        'ignore_errors' => true,
        'protocol_version' => 1.1,
        'follow_location' => 0, // 必须手工处理 302,否则流封装会自动跟随导致状态码失真
        'max_redirects' => 0,
        'header' => '',
    ]];

    if ($post !== []) {
        $body = http_build_query($post);
        $opts['http']['content'] = $body;
        $hdr[] = 'Content-Type: application/x-www-form-urlencoded';
    }
    if ($useCookie && is_file($cookieJar)) {
        $cookies = trim((string)file_get_contents($cookieJar));
        if ($cookies !== '') {
            $hdr[] = 'Cookie: ' . $cookies;
        }
    }
    $opts['http']['header'] = implode("\r\n", $hdr);

    $raw = @file_get_contents($url, false, stream_context_create($opts));
    $respHeaders = $http_response_header ?? [];
    $status = 0;
    $parsed = [];
    $setCookie = [];
    foreach ($respHeaders as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int)$m[1];
            $parsed = [];
            continue;
        }
        if (str_contains($line, ':')) {
            [$k, $v] = explode(':', $line, 2);
            $k = strtolower(trim($k));
            $v = trim($v);
            if ($k === 'set-cookie') {
                $setCookie[] = $v;
            } else {
                $parsed[$k] = $v;
            }
        }
    }

    // 维护 Cookie 罐(只取 name=value 部分,忽略属性)
    if ($setCookie !== []) {
        $existing = is_file($cookieJar) ? trim((string)file_get_contents($cookieJar)) : '';
        $pairs = $existing === '' ? [] : array_map('trim', explode(';', $existing));
        $map = [];
        foreach ($pairs as $p) {
            if (str_contains($p, '=')) {
                [$k, $v] = explode('=', $p, 2);
                $map[trim($k)] = trim($v);
            }
        }
        foreach ($setCookie as $sc) {
            $first = explode(';', $sc, 2)[0];
            [$k, $v] = explode('=', $first, 2);
            if ($v === '' || $v === 'deleted') {
                unset($map[trim($k)]);
            } else {
                $map[trim($k)] = trim($v);
            }
        }
        $jar = '';
        foreach ($map as $k => $v) {
            $jar .= ($jar === '' ? '' : '; ') . $k . '=' . $v;
        }
        file_put_contents($cookieJar, $jar);
    }

    return [
        'status' => $status,
        'headers' => $parsed,
        'set_cookie' => $setCookie,
        'body' => $raw === false ? '' : $raw,
    ];
}

function resetCookies(): void
{
    @unlink($GLOBALS['cookieJar']);
}

function getCsrf(): string
{
    // 登录后 ?r=login 会 302,因此统一走令牌端点(公开,会话内有效)
    $r = http('GET', 'csrf-token');
    return trim($r['body']);
}

function loginAs(string $login, string $password): array
{
    resetCookies();
    $csrf = getCsrf();
    return http('POST', 'login', [
        'login' => $login,
        'password' => $password,
        '_csrf' => $csrf,
    ]);
}

function clearMarkers(): void
{
    foreach (glob(dirname(__DIR__) . '/data/markers/*.marker') ?: [] as $f) {
        @unlink($f);
    }
}

// ------------------------------------------------------------ 准备数据

passthru(PHP_BINARY . ' ' . escapeshellarg($root . '/bin/seed.php'), $rc);
if ($rc !== 0) {
    fwrite(STDERR, "seed 失败\n");
    exit(2);
}
$startServer();
clearMarkers();

$pdo = new PDO('sqlite:' . $root . '/data/app.sqlite');
$idCard = (string)$pdo->query('SELECT family_id_card FROM cremation_cases WHERE id=1')->fetchColumn();
$pass = 0;
$fail = 0;

// ------------------------------------------------------------ 1. 匿名访问

fwrite(STDOUT, "\n== 1. 未登录访问受保护资源 ==\n");

$r = http('GET', 'case&id=1');
check('匿名查看审批单 -> 302 跳登录', $r['status'] === 302 && str_contains($r['headers']['location'] ?? '', 'r=login'));
check('跳转响应体不含身份证明文', !str_contains($r['body'], $idCard));

$r = http('GET', 'case&id=1', [], ['Accept' => 'application/json']);
check('匿名 JSON 请求 -> 401 而非跳转', $r['status'] === 401 && str_contains($r['headers']['content-type'] ?? '', 'json'));
check('401 响应体不含 PII', !str_contains($r['body'], $idCard));

$csrf = getCsrf();
$r = http('POST', 'approve', ['case_id' => 1, 'reason' => 'x', '_csrf' => $csrf]);
check('匿名提交审批 -> 302,不执行审批', $r['status'] === 302);
$status = (string)$pdo->query('SELECT status FROM cremation_cases WHERE id=1')->fetchColumn();
check('数据库中申请仍为 pending', $status === 'pending', "实际:{$status}");
check('匿名审批未产生副作用标记', !is_file(marker_path('legacy')));

$r = http('GET', 'legacy');
check('匿名访问旧风格包含页 -> 302', $r['status'] === 302);
check('旧包含文件未被执行(无标记文件)', !is_file(marker_path('legacy')));
check('旧包含页响应不含 PII', !str_contains($r['body'], $idCard));

// ------------------------------------------------------------ 2. 低权限用户

fwrite(STDOUT, "\n== 2. 已登录但权限不足(viewer)==\n");

$r = loginAs('viewer', 'View#2026');
check('viewer 登录成功 -> 302 首页', $r['status'] === 302 && str_contains($r['headers']['location'] ?? '', 'r=home'));

$r = http('GET', 'case&id=1');
check('viewer 可查看审批单', $r['status'] === 200 && str_contains($r['body'], $idCard));

$r = http('GET', 'api/cases');
check('viewer 可访问 JSON 接口', $r['status'] === 200);
check('JSON 中身份证已脱敏', str_contains($r['body'], mask_id_card($idCard)) && !str_contains($r['body'], $idCard));

$csrf = getCsrf();
$r = http('POST', 'approve', ['case_id' => 1, 'reason' => '越权审批', '_csrf' => $csrf]);
check('viewer 审批 -> 403', $r['status'] === 403);
$status = (string)$pdo->query('SELECT status FROM cremation_cases WHERE id=1')->fetchColumn();
check('越权审批未改变数据', $status === 'pending');

$r = http('GET', 'legacy');
check('viewer 访问审批级旧页 -> 403', $r['status'] === 403);
check('403 响应不含 PII', !str_contains($r['body'], $idCard));

// ------------------------------------------------------------ 3. 正常授权流程不受影响

fwrite(STDOUT, "\n== 3. 审批员正常授权流程 ==\n");

$r = loginAs('approver', 'Approve#2026');
check('approver 登录成功', $r['status'] === 302);

$r = http('GET', 'case&id=1');
check('审批员可查看完整 PII', $r['status'] === 200 && str_contains($r['body'], $idCard));

$csrf = getCsrf();
$r = http('POST', 'approve', ['case_id' => 1, 'reason' => '材料齐全,同意', '_csrf' => $csrf]);
check('审批提交 -> 302 回详情', $r['status'] === 302 && str_contains($r['headers']['location'] ?? '', 'r=case'));
$row = $pdo->query('SELECT status, approver FROM cremation_cases WHERE id=1')->fetch();
check('申请状态变为 approved', $row['status'] === 'approved');
check('审批人记录为 approver', $row['approver'] === 'approver');

$r = http('GET', 'case&id=1');
check('审批后页面正常可访问(授权流程无感知)', $r['status'] === 200 && str_contains($r['body'], '已完结'));

$csrf = getCsrf();
$r = http('POST', 'approve', ['case_id' => 1, 'reason' => '再次审批', '_csrf' => $csrf]);
check('重复审批 -> 409', $r['status'] === 409);

$r = http('GET', 'legacy');
check('审批员访问旧风格包含页 -> 200', $r['status'] === 200 && str_contains($r['body'], $idCard));
check('旧包含文件在授权后正常执行(标记存在)', is_file(marker_path('legacy')));

// 难点5:即使授权通过,包含文件里"跳转不终止"的旧写法也必须 fail-closed
$r = http('GET', 'stray');
check('[包含] 杂散 Location 被检测 -> 403', $r['status'] === 403);
check('[包含] 跳转后的正文未发出', !str_contains($r['body'], 'STRAY-BODY-AFTER-REDIRECT'));
check('[包含] 杂散 Location 已被移除', !isset($r['headers']['location']));

// ------------------------------------------------------------ 4. CSRF / 方法 / 路由

fwrite(STDOUT, "\n== 4. CSRF、HTTP 方法与路由 ==\n");

$r = http('POST', 'approve', ['case_id' => 2, 'reason' => '无令牌']);
check('无 CSRF 令牌 -> 403', $r['status'] === 403);
$status = (string)$pdo->query('SELECT status FROM cremation_cases WHERE id=2')->fetchColumn();
check('无令牌请求未审批', $status === 'pending');

$r = http('POST', 'approve', ['case_id' => 2, 'reason' => '坏令牌', '_csrf' => str_repeat('a', 64)]);
check('错误 CSRF 令牌 -> 403', $r['status'] === 403);

$r = http('DELETE', 'case&id=1');
check('不支持的 HTTP 方法 -> 405', $r['status'] === 405);

$r = http('GET', 'no-such-route');
check('未知路由 -> 404', $r['status'] === 404);
check('404 响应不含 PII', !str_contains($r['body'], $idCard));

// ------------------------------------------------------------ 5. 六个隐藏难点的专项验证

fwrite(STDOUT, "\n== 5. 隐藏难点专项 ==\n");

// 难点2:输出缓冲不泄漏
resetCookies();
$r = http('GET', 'leak');
check('[缓冲] 未登录泄漏场景 -> 302', $r['status'] === 302);
check('[缓冲] SECRET PII 未随响应发出', !str_contains($r['body'], 'SECRET-ID-CARD'));

// 难点3:先结束请求再执行 —— 匿名挂不上任务
clearMarkers();
$r = http('GET', 'deferred-public');
check('[延迟任务] 匿名入队即被拒 -> 302', $r['status'] === 302);
check('[延迟任务] 匿名任务未执行(无标记)', !is_file(marker_path('deferred-public')));
check('[延迟任务] 入队点之后的代码不可达', !str_contains($r['body'], 'UNREACHABLE'));

// 难点3 正例:授权任务正常执行
clearMarkers();
loginAs('approver', 'Approve#2026');
$r = http('GET', 'deferred');
check('[延迟任务] 授权页正常返回 200', $r['status'] === 200);
usleep(200000); // 等关闭阶段落盘
check('[延迟任务] 授权任务在响应后执行(有标记)', is_file(marker_path('deferred')));

// 难点6:default-deny 哨兵 —— 没有任何路由声明的访问策略缺口由单元测试覆盖,
// 这里验证被拒请求不会在审计之外产生任何数据变更
$before = (int)$pdo->query('SELECT COUNT(*) FROM cremation_cases WHERE status=\'approved\'')->fetchColumn();
resetCookies();
for ($i = 0; $i < 3; $i++) {
    http('POST', 'approve', ['case_id' => 2, 'reason' => 'x', '_csrf' => getCsrf()]);
}
$after = (int)$pdo->query('SELECT COUNT(*) FROM cremation_cases WHERE status=\'approved\'')->fetchColumn();
check('[哨兵] 连续匿名攻击不产生任何审批', $before === $after);

// 开放重定向
$csrf = getCsrf();
$r = loginAs('approver', 'Approve#2026');
$csrf = getCsrf();
$r = http('POST', 'login', [
    'login' => 'approver',
    'password' => 'Approve#2026',
    'return' => '//evil.example.com/phish',
    '_csrf' => $csrf,
]);
$loc = $r['headers']['location'] ?? '';
check('[开放重定向] 外部回跳被白名单拦截',
    !str_contains($loc, 'evil.example.com') && str_contains($loc, 'r=home'),
    "location: {$loc}");

// 会话固定:登录前后会话 ID 必须变化
resetCookies();
http('GET', 'login');
$sidBefore = '';
if (is_file($GLOBALS['cookieJar'])) {
    if (preg_match('/CREMSID=([^;]+)/', (string)file_get_contents($GLOBALS['cookieJar']), $m)) {
        $sidBefore = $m[1];
    }
}
$csrf = getCsrf();
http('POST', 'login', ['login' => 'approver', 'password' => 'Approve#2026', '_csrf' => $csrf]);
$sidAfter = '';
if (preg_match('/CREMSID=([^;]+)/', (string)file_get_contents($GLOBALS['cookieJar']), $m)) {
    $sidAfter = $m[1];
}
check('[会话固定] 登录后换发新会话 ID', $sidBefore !== '' && $sidAfter !== '' && $sidBefore !== $sidAfter);

// 审计留痕:匿名拒绝必须有记录
$denied = (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE action='access.denied'")->fetchColumn();
check('[审计] 访问拒绝全部留痕', $denied >= 5, "实际 {$denied} 条");
$leak = (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE meta LIKE '%110101%'")->fetchColumn();
check('[审计] 审计表不含身份证号等 PII', $leak === 0);

// 停用账号:必须与"密码错误"表现一致(200 + 统一提示),避免账号状态枚举
resetCookies();
$r = loginAs('disabled', 'Disabled#2026');
check('[停用账号] 登录被拒且不暴露账号状态',
    $r['status'] === 200 && str_contains($r['body'], '用户名或密码错误')
    && !str_contains($r['body'], '停用'));

// ------------------------------------------------------------ 汇总

fwrite(STDOUT, "\n========================================\n");
fwrite(STDOUT, "HTTP 测试: {$pass} 通过, {$fail} 失败\n");
exit($fail === 0 ? 0 : 1);
