<?php
declare(strict_types=1);

/**
 * PHP 内置开发服务器路由:所有请求都交给前端控制器。
 * 生产环境由 nginx/apache 做等价的 try_files 重写。
 */
require __DIR__ . '/index.php';
