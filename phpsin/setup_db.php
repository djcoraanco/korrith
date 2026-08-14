<?php
// simple helper to create sqlite db and run init.sql
$dir = __DIR__ . '/database';
@mkdir($dir, 0755, true);
$db = $dir . '/database.sqlite';
if (!file_exists($db)) {
    touch($db);
}
$dsn = 'sqlite:' . $db;
$pdo = new PDO($dsn);
$sql = file_get_contents(__DIR__ . '/database/init.sql');
$pdo->exec($sql);
echo "Database initialized.\n";
