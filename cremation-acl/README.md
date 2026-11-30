# 火化审批后台 —— 从零实现的访问控制参考

一个可运行、可测试的 PHP 访问控制实现,专门针对"只发跳转不终止、输出缓冲泄漏、
响应后继续执行、客户端断开、包含文件自带跳转、析构/关闭回调"六类真实隐患。

## 运行与测试

```bash
php bin/seed.php                 # 初始化 SQLite 与演示账号(幂等)
php -S 127.0.0.1:8080 -t public public/router.php   # 启动
php tests/cli_test.php           # 进程级守卫测试(10 项)
php tests/http_test.php          # 端到端 HTTP 测试(49 项)
```

演示账号:

| 账号 | 密码 | 权限 |
|---|---|---|
| approver | Approve#2026 | 查看 PII、批准火化、API |
| viewer | View#2026 | 查看 PII、API(无审批权) |
| disabled | Disabled#2026 | 已停用,登录被拒且不暴露状态 |

## 六类隐患与对应设计

| # | 隐患 | 落点 | 机制 |
|---|---|---|---|
| 1 | `header('Location')` 后不终止,审批照跑 | `Security::deny(): never` | 全系统唯一拒绝出口,集中发响应并 `exit`,静态类型保证调用点之后不可达 |
| 2 | 输出缓冲让跳转头与 PII 正文一起发出 | `bootstrap.php` + `deny()` | 最早期 `ob_start()`;拒绝时 `ob_end_clean()` 清空**每一层**缓冲 |
| 3 | 先结束请求再继续执行 | `Deferred` | 任务**入队即鉴权**,关闭阶段执行前 `runStateHealthy()` 二次复核 |
| 4 | 客户端断开脚本仍跑完 | 全局 | 鉴权全部前置,与 `connection_aborted()` 完全无关;断开只影响传输不影响授权判断 |
| 5 | 被包含文件各自带跳转 | `Security::guardedInclude()` | 先鉴权再包含;返回后检测杂散 `Location`,发现即移除并 403(fail-closed) |
| 6 | `exit` 后析构/关闭回调仍执行 | `ApprovalService` + 哨兵 | 析构/回调自带授权守卫;最先注册、最后执行的 shutdown 哨兵做 default-deny |

## 关键文件

- `src/Security.php` —— 鉴权、统一拒绝出口、缓冲清理、default-deny 哨兵、包含守卫
- `src/Deferred.php` —— "响应后任务"的安全姿势(两道闸)
- `src/ApprovalService.php` —— 带析构守卫的审批服务(服务层二次鉴权)
- `public/index.php` —— 路由表即访问策略,无策略请求被哨兵拒绝
- `public/pages/leak_demo.php` —— 缓冲泄漏反例
- `public/pages/inc/stray_include.php` —— 跳转不终止反例
- `public/pages/deferred_public.php` —— 匿名挂响应后任务反例

## 为什么旧代码会被打穿(根因)

旧后台每个页面自己写 `header('Location: login.php');` 就以为结束了。但 `header()`
**只设置响应头,不改变控制流** —— 后面的数据库读取、审批 UPDATE 全部继续执行。
配合输出缓冲,缓冲区里的家属身份证信息最终和 302 头一起发给了攻击者;攻击者甚至
不用看跳转,直接读响应正文就能拿到数据、完成审批。本实现把"鉴权失败"收敛成一个
**必定终止、必定清空缓冲、必定留痕**的唯一出口,从结构上消除这一整类问题。

## 生产化还需补齐(本参考未展开)

- 账号源从配置文件换成数据库/目录服务,保留"每请求重载权限"以保证停用即时生效
- 登录加速率限制与失败锁定;密码哈希已用 `password_hash`(bcrypt/argon2)
- 反代后重写 `Audit::ip()` 的客户端 IP 获取,不可盲信 `X-Forwarded-For`
- 全站强制 HTTPS(`secure` Cookie 已按 HTTPS 自动启用)
- 更细的对象级授权(如只能审批本机构单据),在 `ApprovalService` 内追加校验
- 部署关闭 `display_errors`(已在 bootstrap 强制)、开放 `open_basedir`
