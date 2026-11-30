<?php
declare(strict_types=1);

namespace Cremation;

/**
 * CSRF 令牌:所有 POST 请求一律校验(含登录接口本身)。
 */
final class Csrf
{
    public static function token(): string
    {
        if (empty($_SESSION['_csrf'])) {
            $_SESSION['_csrf'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['_csrf'];
    }

    public static function check(): bool
    {
        $sent = (string)($_POST['_csrf']
            ?? $_SERVER['HTTP_X_CSRF_TOKEN']
            ?? '');
        return $sent !== ''
            && !empty($_SESSION['_csrf'])
            && hash_equals($_SESSION['_csrf'], $sent);
    }

    public static function require(): void
    {
        if (!self::check()) {
            Security::deny(403, 'CSRF 令牌校验失败');
        }
    }
}
