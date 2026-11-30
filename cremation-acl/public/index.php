<?php
declare(strict_types=1);

/**
 * 单一入口前端控制器。路由表本身就是访问策略:
 * 每个路由显式声明 公开 / 需登录 / 所需权限 / 允许的 HTTP 方法,
 * 没有出现在表里的路径一律 404,没声明策略的请求会被 shutdown 哨兵 403。
 */

use Cremation\Csrf;
use Cremation\Perm;
use Cremation\Security;

require __DIR__ . '/../src/bootstrap.php';

/** @var array<string, array{0:string,1:string,2:array<int,string>}> */
$routes = [
    'home'            => ['pages/home.php',            'login',            ['GET']],
    'login'           => ['pages/login.php',           'public',           ['GET', 'POST']],
    'logout'          => ['pages/logout.php',          'login',            ['POST']],
    'csrf-token'      => ['pages/csrf_token.php',      'public',           ['GET']],
    'case'            => ['pages/case_view.php',       Perm::CASE_VIEW,    ['GET']],
    'api/cases'       => ['pages/api_cases.php',       Perm::API_READ,     ['GET']],
    'approve'         => ['pages/approve.php',         Perm::CASE_APPROVE, ['POST']],
    // 路由层故意声明 public:访问控制由页面内的 guardedInclude 自己完成,
    // 证明"被包含文件自带跳转"的场景也被统一收口
    'legacy'          => ['pages/legacy_page.php',     'public',           ['GET']],
    'deferred'        => ['pages/deferred_demo.php',   Perm::CASE_APPROVE, ['GET']],
    'deferred-public' => ['pages/deferred_public.php', 'public',           ['GET']],
    'leak'            => ['pages/leak_demo.php',       'public',           ['GET']],
    'stray'           => ['pages/stray_page.php',      'public',           ['GET']],
];

$r = (string)($_GET['r'] ?? 'home');

if (!isset($routes[$r])) {
    Security::deny(404, '路由不存在');
}
[$script, $access, $methods] = $routes[$r];

if (!in_array($_SERVER['REQUEST_METHOD'], $methods, true)) {
    Security::deny(405, '仅支持 ' . implode('/', $methods));
}

// 所有状态变更请求统一过 CSRF(登录接口自身也不例外)
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    Csrf::require();
}

if ($access === 'public') {
    Security::declarePublic();
} elseif ($access === 'login') {
    Security::requireLogin();
} else {
    Security::requirePermission($access);
}

require __DIR__ . '/' . $script;
