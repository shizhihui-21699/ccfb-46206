<?php
declare(strict_types=1);

/**
 * 反例改造页:路由声明为 public,访问控制完全由 guardedInclude 完成。
 * 对应难点5 —— 被包含的文件里也有各自的跳转。
 */

use Cremation\Perm;
use Cremation\Security;

Security::guardedInclude(__DIR__ . '/inc/legacy_include.php', Perm::CASE_APPROVE);
