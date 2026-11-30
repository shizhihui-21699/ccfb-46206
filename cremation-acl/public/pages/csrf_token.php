<?php
declare(strict_types=1);

/**
 * CSRF 令牌端点:登录前后都可访问(路由只要求已登录/公开均可)。
 * 页面表单直接内嵌 token;测试与前端脚本通过本端点取令牌。
 */

use Cremation\Csrf;

header('Content-Type: text/plain; charset=UTF-8');
header('Cache-Control: no-store');
echo Csrf::token();
