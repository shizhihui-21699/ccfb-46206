<?php
declare(strict_types=1);

use Cremation\Db;

// api.read 弱于 case.view:机器接口只给脱敏数据,拿不到完整身份证号
$rows = Db::pdo()
    ->query('SELECT id, deceased_name, family_name, family_id_card, status FROM cremation_cases ORDER BY id')
    ->fetchAll();

$out = array_map(static fn(array $r): array => [
    'id' => (int)$r['id'],
    'deceased_name' => $r['deceased_name'],
    'family_name' => mask_name((string)$r['family_name']),
    'family_id_card' => mask_id_card((string)$r['family_id_card']),
    'status' => $r['status'],
], $rows);

header('Content-Type: application/json; charset=UTF-8');
echo json_encode(['data' => $out], JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
