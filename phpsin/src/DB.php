<?php

namespace Src;

class DB {
    public static function pdo(): \PDO
    {
        static $pdo = null;
        if ($pdo !== null) return $pdo;
        $dsn = getenv('DATABASE_DSN') ?: 'sqlite:' . __DIR__ . '/../database/database.sqlite';
        $opts = [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION];
        $pdo = new \PDO($dsn, null, null, $opts);
        return $pdo;
    }
}
