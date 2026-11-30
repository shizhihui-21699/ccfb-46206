<?php
declare(strict_types=1);

/**
 * 这是从旧系统里搬来的包含文件,保留它最初的脆弱写法作为反例:
 *
 *   // 旧代码:只发跳转头,不终止 —— 未登录也会继续跑完下面的审批
 *   header('Location: /login.php');
 *   loadFamilyPii();      // 家属身份证照样进响应
 *   approveCremation();   // 火化照样被批准
 *
 * 改造规则:
 *   1. 文件内不再自行 header 跳转,统一由入口 Security::guardedInclude() 鉴权;
 *   2. 确需二次检查时,只能用会硬终止的 Security::deny();
 *   3. guardedInclude 还会在返回后检测本文件是否私自留下 Location 头,
 *      发现即 fail-closed(403),防止旧写法回归。
 */

use Cremation\Db;
use Cremation\Perm;
use Cremation\Security;

if (!Security::isGranted(Perm::CASE_APPROVE)) {
    // 理论上 guardedInclude 已拦截;这是文件级的第二道保险
    Security::deny(403, '包含文件二次校验失败');
}

// 能走到这里说明身份与权限都已确认,副作用只可能在授权后发生
@mkdir(dirname(marker_path('legacy')), 0700, true);
file_put_contents(marker_path('legacy'), now_ts());

$row = Db::pdo()->query('SELECT * FROM cremation_cases ORDER BY id LIMIT 1')->fetch();
?>
<!doctype html>
<meta charset="utf-8">
<title>旧风格包含页(已纳入统一守卫)</title>
<h1>旧风格包含页</h1>
<p>本页由 <code>guardedInclude()</code> 统一鉴权后才会输出。</p>
<table border="1" cellpadding="6">
  <tr><th>家属姓名</th><td><?= e($row['family_name']) ?></td></tr>
  <tr><th>家属身份证号</th><td><?= e($row['family_id_card']) ?></td></tr>
</table>
