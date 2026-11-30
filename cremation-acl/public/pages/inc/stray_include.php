<?php
declare(strict_types=1);

/**
 * 旧系统残留写法:跳转之后不 exit,正文继续输出。
 * guardedInclude 必须在它返回后发现这个 Location 并整体拒绝。
 */

header('Location: /legacy-login.php'); // 旧写法:没有 exit
echo 'STRAY-BODY-AFTER-REDIRECT';
