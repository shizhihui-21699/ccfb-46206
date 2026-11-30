<?php
declare(strict_types=1);

/**
 * 演示数据初始化:幂等执行,生成 config/app.php 与 data/app.sqlite。
 *   php bin/seed.php
 */

use Cremation\Db;

define('APP_ROOT', dirname(__DIR__));
define('DATA_DIR', APP_ROOT . '/data');
define('CONFIG_FILE', APP_ROOT . '/config/app.php');

require APP_ROOT . '/src/helpers.php';
spl_autoload_register(static function (string $class): void {
    if (!str_starts_with($class, 'Cremation\\')) {
        return;
    }
    require APP_ROOT . '/src/' . str_replace('\\', '/', substr($class, strlen('Cremation\\'))) . '.php';
});

if (!is_dir(DATA_DIR)) {
    mkdir(DATA_DIR, 0700, true);
}
if (!is_dir(DATA_DIR . '/markers')) {
    mkdir(DATA_DIR . '/markers', 0700, true);
}
$dbPath = DATA_DIR . '/app.sqlite';
if (is_file($dbPath)) {
    unlink($dbPath);
}

// ---------------------------------------------------------------- 用户与权限

$users = [
    [
        'id' => 1,
        'login' => 'approver',
        'display_name' => '王审批',
        'password' => 'Approve#2026',
        'active' => true,
        'perms' => [Cremation\Perm::CASE_VIEW, Cremation\Perm::CASE_APPROVE, Cremation\Perm::API_READ],
    ],
    [
        'id' => 2,
        'login' => 'viewer',
        'display_name' => '李查看',
        'password' => 'View#2026',
        'active' => true,
        'perms' => [Cremation\Perm::CASE_VIEW, Cremation\Perm::API_READ],
    ],
    [
        'id' => 3,
        'login' => 'disabled',
        'display_name' => '停用账号',
        'password' => 'Disabled#2026',
        'active' => false,
        'perms' => [Cremation\Perm::CASE_APPROVE],
    ],
];

$config = [
    'db_path' => $dbPath,
    'users' => array_map(static fn(array $u): array => [
        'id' => $u['id'],
        'login' => $u['login'],
        'display_name' => $u['display_name'],
        'password_hash' => password_hash($u['password'], PASSWORD_DEFAULT),
        'active' => $u['active'],
        'perms' => $u['perms'],
    ], $users),
];

if (!is_dir(APP_ROOT . '/config')) {
    mkdir(APP_ROOT . '/config', 0700, true);
}
file_put_contents(
    CONFIG_FILE,
    "<?php\nreturn " . var_export($config, true) . ";\n"
);
chmod(CONFIG_FILE, 0600);

// ---------------------------------------------------------------- 数据库表

$pdo = new PDO('sqlite:' . $dbPath, null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);
$pdo->exec(
    'CREATE TABLE cremation_cases (
        id INTEGER PRIMARY KEY,
        deceased_name TEXT NOT NULL,
        family_name TEXT NOT NULL,
        family_id_card TEXT NOT NULL,
        family_phone TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT \'pending\',
        approver TEXT,
        approval_reason TEXT,
        approved_at TEXT
    )'
);
$pdo->exec(
    'CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        meta TEXT NOT NULL,
        ip TEXT NOT NULL
    )'
);

$cases = [
    ['张三', '张建国', '110101196503074517', '13800000001'],
    ['李四', '李秀兰', '310104197208122233', '13800000002'],
    ['王五', '王志强', '440301198805256677', '13800000003'],
];
$ins = $pdo->prepare(
    'INSERT INTO cremation_cases
        (deceased_name, family_name, family_id_card, family_phone, status)
     VALUES (:d, :f, :idc, :tel, \'pending\')'
);
foreach ($cases as $c) {
    $ins->execute([':d' => $c[0], ':f' => $c[1], ':idc' => $c[2], ':tel' => $c[3]]);
}

echo "seed 完成: {$dbPath}\n";
echo "演示账号:\n";
foreach ($users as $u) {
    printf("  %-9s / %-14s 权限: %s\n", $u['login'], $u['password'], implode(',', $u['perms']));
}
