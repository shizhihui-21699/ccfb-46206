<?php
declare(strict_types=1);

/**
 * 全局辅助函数。
 */

function config(): array
{
    static $cfg = null;
    if ($cfg === null) {
        if (!is_file(CONFIG_FILE)) {
            throw new RuntimeException('缺少 config/app.php,请先运行 php bin/seed.php');
        }
        $cfg = require CONFIG_FILE;
    }
    return $cfg;
}

/** HTML 转义,所有落到页面的变量都必须经过它 */
function e(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function now_ts(): string
{
    return date('c');
}

/** 测试用副作用标记:若受保护动作被非法触发,测试通过文件是否存在即可发现 */
function marker_path(string $name): string
{
    return DATA_DIR . '/markers/' . preg_replace('/[^a-z0-9_-]/i', '_', $name) . '.marker';
}

/** 身份证脱敏:保留前 6 位(地区码)与后 4 位,中间打码 */
function mask_id_card(string $idCard): string
{
    $len = mb_strlen($idCard);
    if ($len <= 10) {
        return str_repeat('*', max($len, 1));
    }
    return mb_substr($idCard, 0, 6) . str_repeat('*', $len - 10) . mb_substr($idCard, -4);
}

/** 姓名脱敏:保留姓氏 */
function mask_name(string $name): string
{
    $len = mb_strlen($name);
    if ($len <= 1) {
        return $name;
    }
    return mb_substr($name, 0, 1) . str_repeat('*', $len - 1);
}
