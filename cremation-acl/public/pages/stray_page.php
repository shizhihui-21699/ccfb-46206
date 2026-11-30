<?php
declare(strict_types=1);

/**
 * 难点5 的 HTTP 级反例:模拟旧包含文件"设置 Location 却不终止"。
 * 入口用 guardedInclude 统一鉴权,授权后包含本文件;
 * guardedInclude 在返回时检测到杂散 Location,移除并 fail-closed(403)。
 */

use Cremation\Perm;
use Cremation\Security;

Security::guardedInclude(__DIR__ . '/inc/stray_include.php', Perm::CASE_APPROVE);
