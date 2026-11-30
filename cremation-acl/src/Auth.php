<?php
declare(strict_types=1);

namespace Cremation;

/**
 * 账号与权限来源(演示用配置文件;生产替换为数据库/目录服务,
 * 关键是"每请求重新加载",账号停用即时生效)。
 */
final class Auth
{
    public static function byId(int $id): ?User
    {
        foreach (config()['users'] as $row) {
            if ($row['id'] === $id) {
                return self::make($row);
            }
        }
        return null;
    }

    public static function byLogin(string $login): ?User
    {
        foreach (config()['users'] as $row) {
            if (hash_equals($row['login'], $login)) {
                // 停用账号返回 null,与"账号不存在"不可区分,避免账号状态枚举
                return self::make($row);
            }
        }
        return null;
    }

    private static function make(array $row): ?User
    {
        if (!(bool)$row['active']) {
            return null;
        }
        return new User(
            (int)$row['id'],
            (string)$row['login'],
            (string)$row['display_name'],
            (string)$row['password_hash'],
            (bool)$row['active'],
            (array)$row['perms'],
        );
    }
}
