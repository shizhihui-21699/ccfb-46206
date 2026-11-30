<?php
declare(strict_types=1);

namespace Cremation;

/** 显式的访问拒绝异常,可从任意深度抛出,最终都汇入 Security::deny() */
final class AccessDenied extends \RuntimeException
{
    public function __construct(string $message = 'forbidden', int $status = 403)
    {
        parent::__construct($message, $status);
    }
}
