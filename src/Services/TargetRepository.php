<?php

declare(strict_types=1);

namespace App\Services;

use App\Database;
use App\HttpException;

/**
 * Read-side queries for targets and everything that hangs off them.
 */
final class TargetRepository
{
    /** @return array<string, mixed> */
    public static function find(int $id): array
    {
        $st = Database::get()->prepare('SELECT * FROM targets WHERE id = ?');
        $st->execute([$id]);
        $row = $st->fetch();
        if (!$row) {
            throw HttpException::notFound('Ціль не знайдено');
        }
        return $row;
    }

    public static function assertExists(int $id): void
    {
        $st = Database::get()->prepare('SELECT 1 FROM targets WHERE id = ?');
        $st->execute([$id]);
        if (!$st->fetchColumn()) {
            throw HttpException::notFound('Ціль не знайдено');
        }
    }

    /**
     * Target with all related collections.
     *
     * @return array<string, mixed>
     */
    public static function full(int $id): array
    {
        $pdo = Database::get();
        $target = self::find($id);

        $fetch = static function (string $sql) use ($pdo, $id): array {
            $st = $pdo->prepare($sql);
            $st->execute([$id]);
            return $st->fetchAll();
        };

        $services = $fetch(
            'SELECT * FROM services WHERE target_id = ? ORDER BY ip, protocol, port'
        );
        foreach ($services as &$s) {
            $s['nse_scripts'] = $s['nse_scripts'] !== null ? (json_decode((string) $s['nse_scripts'], true) ?: []) : [];
        }
        unset($s);

        $target['services'] = $services;
        $target['attacks'] = $fetch(
            "SELECT * FROM attacks WHERE target_id = ?
             ORDER BY FIELD(stage, 'recon','initial_access','privesc','lateral_movement','post_exploit'), created_at, id"
        );
        $target['credentials'] = $fetch('SELECT * FROM credentials WHERE target_id = ? ORDER BY id');
        $target['flags'] = $fetch(
            "SELECT * FROM flags WHERE target_id = ? ORDER BY FIELD(flag_type, 'user','root','web','custom'), captured_at"
        );
        $target['links'] = $fetch('SELECT * FROM links WHERE target_id = ? ORDER BY created_at DESC, id DESC');
        $target['web_paths'] = $fetch(
            'SELECT * FROM web_paths WHERE target_id = ? ORDER BY tool, status_code, url'
        );
        $target['imports'] = $fetch('SELECT * FROM scan_imports WHERE target_id = ? ORDER BY imported_at DESC, id DESC');

        return $target;
    }
}
