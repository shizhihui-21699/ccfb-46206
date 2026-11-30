<?php
declare(strict_types=1);

namespace Cremation;

/**
 * 集中式访问控制 —— 全系统鉴权失败只有 deny() 这一条出口。
 *
 * 设计要点对应需求中的六个隐藏难点:
 *  1. header(Location) 不终止 ........ deny() 统一发响应并硬 exit,返回类型 never
 *  2. 输出缓冲泄漏跳转后正文 ......... 最早 ob_start();deny() 清空全部缓冲层
 *  3. 先结束请求再继续执行 ........... Deferred 入队即鉴权 + 执行前二次校验(见 Deferred.php)
 *  4. 客户端断开脚本照跑 ............. 鉴权与连接状态完全无关,全部前置
 *  5. 被包含文件自带跳转 ............. guardedInclude() 统一守卫 + 杂散 Location 检测
 *  6. exit 后析构/关闭回调仍执行 ..... 回调自带守卫 + shutdownSentinel() default-deny
 */
final class Security
{
    private static ?User $user = null;

    /** @var array<string, true> 当前请求身份拥有的权限表 */
    private static array $perms = [];

    /** 本请求是否已被显式放行(声明 public 或授权检查通过) */
    private static bool $resolved = false;
    private static bool $public = false;
    private static bool $denied = false;
    private static bool $finalSent = false;

    /**
     * 本进程实际设置过的响应头。不能只靠 headers_list():
     * CLI 等 SAPI 下它不收集 header() 调用,杂散 Location 检测会漏报。
     * header_register_callback 在头发送前触发,HTTP/CLI 行为一致。
     * @var list<string>
     */
    private static array $sentHeaders = [];

    public static function start(): void
    {
        // ===== 难点2:在任何业务输出之前打开缓冲,失败时才能整体丢弃正文 =====
        if (ob_get_level() === 0) {
            ob_start();
        }

        // ===== 安全会话参数(必须在 session_start 之前) =====
        $https = (!empty($_SERVER['HTTPS']) && strcasecmp($_SERVER['HTTPS'], 'off') !== 0);
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'domain' => '',
            'secure' => $https,        // 生产全站 HTTPS 时自动启用
            'httponly' => true,       // 页面 JS 无法读取会话 Cookie
            'samesite' => 'Lax',      // 跨站 POST 不携带 Cookie,CSRF 纵深防御
        ]);
        ini_set('session.use_only_cookies', '1');
        ini_set('session.use_strict_mode', '1');
        session_name('CREMSID');
        session_start();

        // 任何未捕获异常都 fail-closed,绝不把堆栈/细节抛给浏览器
        set_exception_handler([self::class, 'onException']);
        set_error_handler(static function (int $no, string $str, string $file, int $line): bool {
            if (!(error_reporting() & $no)) {
                return false;
            }
            throw new \ErrorException($str, 0, $no, $file, $line);
        });

        // 头发送前快照:headers_list() 在 CLI SAPI 下不可靠,以此为准
        header_register_callback(static function (): void {
            self::$sentHeaders = headers_list();
        });

        // ===== 难点6:最先注册 => 关闭阶段最后执行,充当 default-deny 哨兵 =====
        register_shutdown_function([self::class, 'shutdownSentinel']);

        self::restoreIdentity();
    }

    // ---------------------------------------------------------------- 身份

    private static function restoreIdentity(): void
    {
        $uid = (int)($_SESSION['uid'] ?? 0);
        if ($uid <= 0) {
            return;
        }
        $user = Auth::byId($uid);
        if ($user === null) {
            // 会话引用了已删除/停用的账号:清空会话,按匿名处理
            $_SESSION = [];
            return;
        }
        self::$user = $user;
        self::$perms = array_fill_keys($user->perms, true);
    }

    public static function login(User $user): void
    {
        // 防会话固定:登录成功必须换发新会话 ID
        session_regenerate_id(true);
        $_SESSION['uid'] = $user->id;
        self::$user = $user;
        self::$perms = array_fill_keys($user->perms, true);
    }

    public static function logout(): void
    {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $p = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
        }
        session_destroy();
        self::$user = null;
        self::$perms = [];
    }

    public static function currentUser(): ?User
    {
        return self::$user;
    }

    // ---------------------------------------------------------------- 鉴权

    /** 公开页面必须显式声明,否则哨兵会按 default-deny 处理 */
    public static function declarePublic(): void
    {
        self::$public = true;
        self::$resolved = true;
    }

    public static function requireLogin(): void
    {
        if (self::$user === null) {
            self::deny(401, '未登录');
        }
        self::$resolved = true;
    }

    public static function requirePermission(string $perm): void
    {
        self::requireLogin();
        if (!isset(self::$perms[$perm])) {
            self::deny(403, '缺少权限: ' . $perm);
        }
        self::$resolved = true;
    }

    public static function isGranted(string $perm): bool
    {
        return isset(self::$perms[$perm]);
    }

    public static function isDenied(): bool
    {
        return self::$denied;
    }

    public static function isResolved(): bool
    {
        return self::$resolved;
    }

    /**
     * 关闭阶段/析构函数用来判断"现在做有副作用的事是否安全"。
     * 被拒请求、发生致命错误的请求一律不安全。
     */
    public static function runStateHealthy(): bool
    {
        if (self::$denied || !self::$resolved) {
            return false;
        }
        $last = error_get_last();
        if ($last !== null && in_array(
            $last['type'],
            [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR],
            true
        )) {
            return false;
        }
        return true;
    }

    // ---------------------------------------------------------------- 包含

    /**
     * 难点5:被包含文件里也有各自的跳转。
     * 统一入口:先鉴权再包含;包含结束后若发现文件私自设置了 Location 却没终止,
     * 说明它仍是旧的"跳转后继续执行"写法,fail-closed。
     */
    public static function guardedInclude(string $file, string $perm): void
    {
        self::requirePermission($perm); // 不通过即 deny()+exit,文件根本不会执行
        require $file;

        foreach (self::effectiveHeaders() as $header) {
            if (stripos($header, 'Location:') === 0) {
                header_remove('Location');
                self::$sentHeaders = array_values(array_filter(
                    self::$sentHeaders,
                    static fn(string $h): bool => stripos($h, 'Location:') !== 0
                ));
                try {
                    Audit::log('include.stray_redirect', ['file' => basename($file)]);
                } catch (\Throwable) {
                }
                self::deny(403, '被包含文件存在未终止的跳转,已中止');
            }
        }
    }

    /** headers_list() 与回调快照的并集,兼容各 SAPI */
    private static function effectiveHeaders(): array
    {
        return array_values(array_unique(array_merge(headers_list(), self::$sentHeaders)));
    }

    // ---------------------------------------------------------------- 出口

    /**
     * 全系统唯一的拒绝出口。返回 never:静态分析即可保证调用点之后的代码不可达。
     */
    public static function deny(int $status = 403, string $message = ''): never
    {
        self::$denied = true;
        self::$resolved = true;

        // ===== 难点2:丢弃每一层输出缓冲,跳转头之前 echo 出的身份证信息不会发出 =====
        while (ob_get_level() > 0) {
            ob_end_clean();
        }

        $wantsJson = self::wantsJson();

        if (!headers_sent()) {
            header_remove();
            header('Cache-Control: no-store, no-cache, must-revalidate');
            header('Pragma: no-cache');
            header('X-Content-Type-Options: nosniff');

            if ($status === 401 && !$wantsJson) {
                // 浏览器的未认证请求:302 到登录页(响应体不含任何业务数据)
                http_response_code(302);
                header('Location: ' . self::loginUrl());
                header('Content-Type: text/html; charset=UTF-8');
                echo "<!doctype html><meta charset=\"utf-8\">"
                    . "<p>未登录,正在跳转到 <a href=\"" . e(self::loginUrl()) . "\">登录页</a>。</p>";
            } elseif ($wantsJson) {
                // API 客户端:标准 401/403 JSON,不做跳转
                http_response_code($status === 401 ? 401 : 403);
                header('Content-Type: application/json; charset=UTF-8');
                echo json_encode(
                    ['error' => $status === 401 ? 'unauthenticated' : 'forbidden'],
                    JSON_UNESCAPED_UNICODE
                );
            } else {
                http_response_code($status);
                header('Content-Type: text/html; charset=UTF-8');
                $title = match ($status) {
                    403 => '禁止访问',
                    404 => '资源不存在',
                    405 => '方法不允许',
                    409 => '请求冲突',
                    default => '请求错误',
                };
                echo '<!doctype html><meta charset="utf-8"><title>' . $status . ' ' . e($title) . '</title>'
                    . '<h1>' . $status . ' ' . e($title) . '</h1>'
                    . ($message !== '' ? '<p>' . e($message) . '</p>' : '');
            }
        } else {
            // 极端兜底:有人绕过缓冲把头发出去了。宁可追加错误提示,也绝不继续业务。
            http_response_code($status);
            echo "\n[access denied]";
        }

        self::$finalSent = true;

        // 审计只记录路由与状态,绝不记录 POST 体或任何 PII
        try {
            Audit::log('access.denied', [
                'status' => $status,
                'route' => (string)($_GET['r'] ?? '-'),
                'reason' => $message,
            ]);
        } catch (\Throwable) {
        }

        // ===== 难点1/6:硬终止。exit 之后 shutdown 函数与析构仍会跑,所以它们全部带守卫 =====
        exit;
    }

    public static function onException(\Throwable $ex): void
    {
        if ($ex instanceof AccessDenied) {
            self::deny($ex->getCode() >= 400 ? $ex->getCode() : 403, $ex->getMessage());
        }
        error_log('[unhandled] ' . get_class($ex) . ': ' . $ex->getMessage()
            . ' @ ' . $ex->getFile() . ':' . $ex->getLine());
        if ($ex instanceof \DomainException) {
            self::deny(409, $ex->getMessage());
        }
        self::deny(500, '服务器内部错误');
    }

    /**
     * 难点6:default-deny 哨兵。最先注册 => 最后执行。
     * - 请求走完却没有任何代码声明访问策略 => 拒绝
     * - 致命错误中断 => 拒绝
     * - 正常授权请求 => 统一 flush 业务缓冲(授权流程无感知)
     */
    public static function shutdownSentinel(): void
    {
        $fatal = error_get_last();
        if ($fatal !== null && in_array(
            $fatal['type'],
            [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR],
            true
        )) {
            self::$denied = true;
            self::$resolved = true;
        }

        if (!self::$resolved) {
            self::deny(403, '未声明访问策略(default-deny)');
        }
        if (self::$denied && !self::$finalSent) {
            self::deny(403);
        }
        if (!self::$denied) {
            while (ob_get_level() > 0) {
                ob_end_flush();
            }
        }
    }

    // ---------------------------------------------------------------- 工具

    public static function wantsJson(): bool
    {
        $accept = (string)($_SERVER['HTTP_ACCEPT'] ?? '');
        $xRequested = strtolower((string)($_SERVER['HTTP_X_REQUESTED_WITH'] ?? ''));
        return str_contains($accept, 'application/json') || $xRequested === 'xmlhttprequest';
    }

    public static function loginUrl(): string
    {
        return '/index.php?r=login';
    }

    /**
     * 登录后回跳地址白名单化:只允许站内绝对路径,
     * 堵死 //evil.com、/\evil.com、https://evil.com 形式的开放重定向。
     */
    public static function safeReturn(string $url): string
    {
        if ($url === '' || $url[0] !== '/'
            || str_starts_with($url, '//') || str_starts_with($url, '/\\')) {
            return '/index.php?r=home';
        }
        return $url;
    }
}
