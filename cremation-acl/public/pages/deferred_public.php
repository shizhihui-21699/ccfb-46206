<?php
declare(strict_types=1);

/**
 * 难点3 反例(匿名路径):公开页面试图挂一个需要审批权限的响应后任务。
 * afterResponse() 在入队瞬间就会 deny()+exit —— 任务根本挂不上,
 * 下面的 echo 也永远不会执行。
 */

use Cremation\Deferred;
use Cremation\Perm;

Deferred::afterResponse(Perm::CASE_APPROVE, static function (): void {
    @mkdir(dirname(marker_path('deferred-public')), 0700, true);
    file_put_contents(marker_path('deferred-public'), 'should-never-exist');
});

echo 'UNREACHABLE';
