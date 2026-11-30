<?php
declare(strict_types=1);

use Cremation\Db;
use Cremation\Perm;
use Cremation\Security;

$user = Security::currentUser();
$pdo = Db::pdo();
$cases = $pdo->query('SELECT id, deceased_name, status FROM cremation_cases ORDER BY id')->fetchAll();
?>
<!doctype html>
<meta charset="utf-8">
<title>火化审批后台</title>
<h1>火化审批后台</h1>
<p>当前身份:<?= e($user->displayName) ?>（<?= e($user->login) ?>）</p>
<p>
  <a href="?r=home">首页</a> |
  <?php if (Security::isGranted(Perm::CASE_VIEW)): ?>
    <a href="?r=case&amp;id=1">查看审批单(含家属信息)</a> |
  <?php endif; ?>
  <?php if (Security::isGranted(Perm::API_READ)): ?>
    <a href="?r=api/cases">JSON 接口</a> |
  <?php endif; ?>
  <a href="?r=legacy">旧风格包含页</a> |
  <a href="?r=deferred">响应后任务(授权)</a> |
  <a href="?r=deferred-public">响应后任务(匿名)</a> |
  <a href="?r=leak">缓冲泄漏场景</a>
</p>
<form method="post" action="?r=logout">
  <input type="hidden" name="_csrf" value="<?= e(Cremation\Csrf::token()) ?>">
  <button type="submit">退出登录</button>
</form>

<h2>审批单列表</h2>
<table border="1" cellpadding="6">
  <tr><th>ID</th><th>逝者姓名</th><th>状态</th><th>操作</th></tr>
  <?php foreach ($cases as $c): ?>
    <tr>
      <td><?= (int)$c['id'] ?></td>
      <td><?= e($c['deceased_name']) ?></td>
      <td><?= e($c['status']) ?></td>
      <td>
        <?php if (Security::isGranted(Perm::CASE_VIEW)): ?>
          <a href="?r=case&amp;id=<?= (int)$c['id'] ?>">查看</a>
        <?php else: ?>无权限 <?php endif; ?>
      </td>
    </tr>
  <?php endforeach; ?>
</table>
