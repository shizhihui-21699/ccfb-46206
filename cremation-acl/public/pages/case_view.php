<?php
declare(strict_types=1);

use Cremation\Csrf;
use Cremation\Db;
use Cremation\Perm;
use Cremation\Security;

$id = (int)($_GET['id'] ?? 0);
$stmt = Db::pdo()->prepare('SELECT * FROM cremation_cases WHERE id = :id');
$stmt->execute([':id' => $id]);
$case = $stmt->fetch();

if ($case === false) {
    Security::deny(404, '审批单不存在');
}
?>
<!doctype html>
<meta charset="utf-8">
<title>审批单 #<?= (int)$case['id'] ?></title>
<h1>审批单 #<?= (int)$case['id'] ?></h1>
<p><a href="?r=home">返回列表</a></p>
<table border="1" cellpadding="6">
  <tr><th>逝者姓名</th><td><?= e($case['deceased_name']) ?></td></tr>
  <tr><th>状态</th><td><?= e($case['status']) ?></td></tr>
  <tr><th>家属姓名</th><td><?= e($case['family_name']) ?></td></tr>
  <tr><th>家属身份证号</th><td><?= e($case['family_id_card']) ?></td></tr>
  <tr><th>联系电话</th><td><?= e($case['family_phone']) ?></td></tr>
  <tr><th>审批人</th><td><?= e($case['approver'] ?? '-') ?></td></tr>
</table>

<?php if (Security::isGranted(Perm::CASE_APPROVE) && $case['status'] === 'pending'): ?>
  <h2>审批</h2>
  <?php if (($_GET['msg'] ?? '') === 'ok'): ?><p style="color:#070">已批准</p><?php endif; ?>
  <form method="post" action="?r=approve">
    <input type="hidden" name="_csrf" value="<?= e(Csrf::token()) ?>">
    <input type="hidden" name="case_id" value="<?= (int)$case['id'] ?>">
    <p>审批意见 <input name="reason" required></p>
    <button type="submit">批准火化</button>
  </form>
<?php elseif ($case['status'] !== 'pending'): ?>
  <p>该申请已完结,不可重复审批。</p>
<?php else: ?>
  <p>你只有查看权限,不能审批。</p>
<?php endif; ?>
