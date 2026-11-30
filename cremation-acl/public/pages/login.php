<?php
declare(strict_types=1);

use Cremation\Auth;
use Cremation\Security;

if (Security::currentUser() !== null) {
    header('Location: ?r=home');
    exit;
}

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $login = trim((string)($_POST['login'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $user = Auth::byLogin($login);
    // 账号不存在与密码错误返回完全相同的提示,避免账号枚举
    if ($user === null || !$user->verifyPassword($password)) {
        $error = '用户名或密码错误';
    } else {
        Security::login($user);
        header('Location: ' . Security::safeReturn((string)($_POST['return'] ?? '')));
        exit;
    }
}
?>
<!doctype html>
<meta charset="utf-8">
<title>登录</title>
<h1>登录</h1>
<?php if ($error !== ''): ?><p style="color:#b00"><?= e($error) ?></p><?php endif; ?>
<form method="post" action="?r=login">
  <input type="hidden" name="_csrf" value="<?= e(Cremation\Csrf::token()) ?>">
  <p>账号 <input name="login" autocomplete="username" required></p>
  <p>密码 <input name="password" type="password" autocomplete="current-password" required></p>
  <p><button type="submit">登录</button></p>
</form>
<p>演示账号:approver / Approve#2026(审批员)、viewer / View#2026(仅查看)</p>
