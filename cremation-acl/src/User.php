<?php
declare(strict_types=1);

namespace Cremation;

/** 不可变身份对象。注意:会话里只存 uid,权限每个请求重新从配置加载 */
final class User
{
    public function __construct(
        public readonly int $id,
        public readonly string $login,
        public readonly string $displayName,
        public readonly string $passwordHash,
        public readonly bool $active,
        /** @var string[] */
        public readonly array $perms,
    ) {
    }

    public function verifyPassword(string $plain): bool
    {
        return $plain !== '' && password_verify($plain, $this->passwordHash);
    }
}
