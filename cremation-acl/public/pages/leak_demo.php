<?php
declare(strict_types=1);

/**
 * 难点2 的可执行反例:模拟旧代码"先 echo 正文,再跳转且不终止"的顺序。
 * 路由虽为 public,页面内部模拟一个需要登录的动作并调用统一出口 deny()。
 * 预期:响应里只有 302/登录提示,SECRET 标记被输出缓冲整体丢弃。
 */

// 旧系统里层层嵌套的输出缓冲
ob_start();
ob_start();

// 旧代码在鉴权之前就把 PII 吐进了缓冲
echo 'SECRET-ID-CARD-110101199001011234';
echo '<p>家属身份证号明文已经生成在缓冲区内</p>';

// 旧写法(反例):
//   header('Location: ?r=login');   // 没有 exit —— 上面的明文随缓冲一起发出
//
// 新写法:唯一拒绝出口,清空全部缓冲层后硬终止
Cremation\Security::deny(401, '未登录');
