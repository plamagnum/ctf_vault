<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\HttpException;
use App\Request;
use App\Response;
use App\Schema;
use App\Services\TargetRepository;
use App\Validator;
use PDOException;

final class TargetController
{
    /** GET /api/targets?status=&platform=&category= */
    public function index(Request $req): Response
    {
        $where = [];
        $args = [];
        $filters = [
            'status'   => Schema::STATUSES,
            'platform' => Schema::PLATFORMS,
            'category' => Schema::CATEGORIES,
        ];
        foreach ($filters as $field => $allowed) {
            $value = $req->queryString($field);
            if ($value === null) {
                continue;
            }
            if (!in_array($value, $allowed, true)) {
                throw HttpException::unprocessable("Невідоме значення фільтра {$field}", [$field => implode(', ', $allowed)]);
            }
            $where[] = "t.{$field} = ?";
            $args[] = $value;
        }

        $sql = 'SELECT t.id, t.name, t.platform, t.ip_or_url, t.os, t.difficulty, t.category, t.status,
                       t.created_at, t.updated_at,
                       (SELECT COUNT(*) FROM services s WHERE s.target_id = t.id AND s.state = \'open\') AS ports_count,
                       (SELECT COUNT(*) FROM attacks a WHERE a.target_id = t.id) AS attacks_count,
                       (SELECT COUNT(*) FROM flags f WHERE f.target_id = t.id) AS flags_count,
                       (SELECT COUNT(*) FROM credentials c WHERE c.target_id = t.id) AS creds_count
                FROM targets t'
            . ($where ? ' WHERE ' . implode(' AND ', $where) : '')
            . " ORDER BY FIELD(t.status, 'in_progress','pwned','archived'), t.updated_at DESC, t.id DESC";

        $st = Database::get()->prepare($sql);
        $st->execute($args);
        return Response::json(['data' => $st->fetchAll()]);
    }

    /** POST /api/targets */
    public function store(Request $req): Response
    {
        $data = Validator::validate($req->json(), Schema::target());
        $cols = array_keys($data);

        $sql = sprintf(
            'INSERT INTO targets (%s) VALUES (%s)',
            implode(', ', $cols),
            implode(', ', array_fill(0, count($cols), '?'))
        );
        try {
            $pdo = Database::get();
            $pdo->prepare($sql)->execute(array_values($data));
            $id = (int) $pdo->lastInsertId();
        } catch (PDOException $e) {
            self::rethrowDuplicate($e);
        }
        return Response::json(['data' => TargetRepository::full($id)], 201);
    }

    /** GET /api/targets/{id} */
    public function show(Request $req, array $params): Response
    {
        return Response::json(['data' => TargetRepository::full($params['id'])]);
    }

    /** PATCH /api/targets/{id} */
    public function update(Request $req, array $params): Response
    {
        $id = $params['id'];
        TargetRepository::assertExists($id);
        $data = Validator::validate($req->json(), Schema::target(), partial: true);

        $sets = implode(', ', array_map(static fn (string $c): string => "{$c} = ?", array_keys($data)));
        try {
            Database::get()
                ->prepare("UPDATE targets SET {$sets}, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                ->execute([...array_values($data), $id]);
        } catch (PDOException $e) {
            self::rethrowDuplicate($e);
        }
        return Response::json(['data' => TargetRepository::find($id)]);
    }

    /** DELETE /api/targets/{id} */
    public function destroy(Request $req, array $params): Response
    {
        $st = Database::get()->prepare('DELETE FROM targets WHERE id = ?');
        $st->execute([$params['id']]);
        if ($st->rowCount() === 0) {
            throw HttpException::notFound('Ціль не знайдено');
        }
        return Response::noContent();
    }

    private static function rethrowDuplicate(PDOException $e): never
    {
        if (($e->errorInfo[1] ?? null) === 1062) {
            throw HttpException::unprocessable('Ціль з такою назвою вже існує', ['name' => 'Назва має бути унікальною']);
        }
        throw $e;
    }
}
