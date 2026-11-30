<?php
declare(strict_types=1);

/**
 * 统一引导文件:任何入口( front controller / 被包含页面 )都必须先经过这里。
 * 顺序极其重要:输出缓冲 -> 安全会话 -> 异常兜底 -> default-deny 哨兵 -> 身份恢复。
 */

define('APP_ROOT', dirname(__DIR__));
define('DATA_DIR', APP_ROOT . '/data');
define('CONFIG_FILE', APP_ROOT . '/config/app.php');

require APP_ROOT . '/src/helpers.php';

spl_autoload_register(static function (string $class): void {
    if (!str_starts_with($class, 'Cremation\\')) {
        return;
    }
    $file = APP_ROOT . '/src/' . str_replace('\\', '/', substr($class, strlen('Cremation\\'))) . '.php';
    if (is_file($file)) {
        require $file;
    }
});

// 运行期目录(seed 也会创建,这里兜底,保证 error_log 有处可写)
if (!is_dir(DATA_DIR)) {
    mkdir(DATA_DIR, 0700, true);
}

// 错误绝不回显到响应正文,只落日志 —— 报错信息本身也可能泄漏内部结构
ini_set('display_errors', '0');
ini_set('log_errors', '1');
ini_set('error_log', DATA_DIR . '/php-error.log');
error_reporting(E_ALL);

Cremation\Security::start();
