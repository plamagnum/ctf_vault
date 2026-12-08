<?php

declare(strict_types=1);

namespace App;

use PDO;
use PDOException;
use RuntimeException;

/**
 * Lazily created, process-wide PDO connection.
 */
final class Database
{
    private static ?PDO $pdo = null;

    private function __construct()
    {
    }

    public static function get(): PDO
    {
        if (self::$pdo === null) {
            self::$pdo = self::connect();
        }
        return self::$pdo;
    }

    /** Used by tests / CLI scripts to inject a connection. */
    public static function set(PDO $pdo): void
    {
        self::$pdo = $pdo;
    }

    private static function connect(): PDO
    {
        $host = getenv('DB_HOST') ?: '127.0.0.1';
        $port = getenv('DB_PORT') ?: '3306';
        $name = getenv('DB_NAME') ?: 'ctf_vault';
        $user = getenv('DB_USER') ?: 'vault';
        $pass = getenv('DB_PASSWORD') ?: '';

        $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $host, $port, $name);
        $options = [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
            PDO::ATTR_STRINGIFY_FETCHES  => false,
            PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci, time_zone = '+00:00'",
        ];

        // The DB container may still be finishing its first-run initialisation.
        $lastError = null;
        for ($attempt = 1; $attempt <= 5; $attempt++) {
            try {
                return new PDO($dsn, $user, $pass, $options);
            } catch (PDOException $e) {
                $lastError = $e;
                usleep(400_000 * $attempt);
            }
        }
        throw new RuntimeException('Database connection failed: ' . ($lastError?->getMessage() ?? 'unknown'), 0, $lastError);
    }

    /**
     * Run a callable inside a transaction.
     *
     * @template T
     * @param callable(PDO): T $fn
     * @return T
     */
    public static function transaction(callable $fn): mixed
    {
        $pdo = self::get();
        $pdo->beginTransaction();
        try {
            $result = $fn($pdo);
            $pdo->commit();
            return $result;
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }
    }
}
