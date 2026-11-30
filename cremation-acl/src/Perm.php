<?php
declare(strict_types=1);

namespace Cremation;

/** 权限常量集中管理,避免页面里散落魔法字符串 */
final class Perm
{
    public const CASE_VIEW = 'case.view';       // 查看家属信息(PII)
    public const CASE_APPROVE = 'case.approve'; // 批准/驳回火化
    public const API_READ = 'api.read';         // 机器接口读取
}
