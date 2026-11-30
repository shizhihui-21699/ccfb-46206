<?php
declare(strict_types=1);

/**
 * 难点3 正例(授权路径):先返回响应,再执行后台任务。
 * 任务在入队时已通过 CASE_APPROVE 鉴权,关闭阶段还会二次复核。
 */

use Cremation\Deferred;
use Cremation\Perm;

Deferred::afterResponse(Perm::CASE_APPROVE, static function (): void {
    @mkdir(dirname(marker_path('deferred')), 0700, true);
    file_put_contents(marker_path('deferred'), 'approved-job:' . now_ts());
});

Deferred::finishRequest();
?>
<!doctype html>
<meta charset="utf-8">
<title>响应后任务(授权)</title>
<h1>响应已返回,后台任务由关闭阶段执行</h1>
<p>排队任务数:<?= Deferred::queuedCount() ?></p>
