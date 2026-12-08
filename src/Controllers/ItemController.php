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

/**
 * Generic CRUD for entities that belong to a target:
 * attacks, credentials, flags, links (+ delete-only services / web_paths),
 * and the global links knowledge base.
 */
final class ItemController
{
    /** @return array<string, array<string, mixed>> */
    private static function schemaFor(string $entity): array
    {
        return match ($entity) {
            'attacks'     => Schema::attack(),
            'credentials' => Schema::credential(),
            'flags'       => Schema::flag(),
            'links'       => Schema::link(),
            default       => throw HttpException::notFound('Unknown entity'),
        };
    }

    /** POST /api/targets/{id}/{entity} */
    public function store(string $entity, Request $req, array $params): Response
    {
        $targetId = $params['id'];
        TargetRepository::assertExists($targetId);
        $data = Validator::validate($req->json(), self::schemaFor($entity));
        if ($entity === 'attacks' && isset($data['cve'])) {
            $data['cve'] = strtoupper($data['cve']);
        }
        $data = ['target_id' => $targetId] + $data;

        $row = $this->insert($entity, $data);
        $this->touchTarget($targetId);
        return Response::json(['data' => $row], 201);
    }

    /** PATCH /api/{entity}/{itemId} */
    public function update(string $entity, Request $req, array $params): Response
    {
        $item = $this->findItem($entity, $params['itemId']);
        $data = Validator::validate($req->json(), self::schemaFor($entity), partial: true);
        if ($entity === 'attacks' && isset($data['cve'])) {
            $data['cve'] = strtoupper($data['cve']);
        }

        $sets = implode(', ', array_map(static fn (string $c): string => "{$c} = ?", array_keys($data)));
        Database::get()
            ->prepare("UPDATE {$entity} SET {$sets} WHERE id = ?")
            ->execute([...array_values($data), $item['id']]);

        if ($item['target_id'] !== null) {
            $this->touchTarget((int) $item['target_id']);
        }
        return Response::json(['data' => $this->findItem($entity, $item['id'])]);
    }

    /** DELETE /api/{entity}/{itemId} */
    public function destroy(string $entity, Request $req, array $params): Response
    {
        if (!in_array($entity, ['attacks', 'credentials', 'flags', 'links', 'services', 'web_paths'], true)) {
            throw HttpException::notFound();
        }
        $item = $this->findItem($entity, $params['itemId']);
        Database::get()->prepare("DELETE FROM {$entity} WHERE id = ?")->execute([$item['id']]);
        if ($item['target_id'] !== null) {
            $this->touchTarget((int) $item['target_id']);
        }
        return Response::noContent();
    }

    /** GET /api/links?global=1&tag=&type=&target_id= */
    public function listLinks(Request $req): Response
    {
        $where = [];
        $args = [];

        if ($req->queryString('global') === '1') {
            $where[] = 'l.target_id IS NULL';
        } elseif (($tid = $req->queryString('target_id')) !== null) {
            if (!ctype_digit($tid)) {
                throw HttpException::unprocessable('target_id must be an integer');
            }
            $where[] = 'l.target_id = ?';
            $args[] = (int) $tid;
        }
        if (($tag = $req->queryString('tag')) !== null) {
            $where[] = 'FIND_IN_SET(?, l.tags) > 0';
            $args[] = mb_strtolower($tag);
        }
        if (($type = $req->queryString('type')) !== null) {
            if (!in_array($type, Schema::LINK_TYPES, true)) {
                throw HttpException::unprocessable('Unknown link type', ['type' => implode(', ', Schema::LINK_TYPES)]);
            }
            $where[] = 'l.link_type = ?';
            $args[] = $type;
        }

        $sql = 'SELECT l.*, t.name AS target_name FROM links l LEFT JOIN targets t ON t.id = l.target_id'
            . ($where ? ' WHERE ' . implode(' AND ', $where) : '')
            . ' ORDER BY l.created_at DESC, l.id DESC';
        $st = Database::get()->prepare($sql);
        $st->execute($args);
        $links = $st->fetchAll();

        // Tag cloud for the same scope (ignoring the tag filter itself).
        $tagCounts = [];
        foreach ($links as $l) {
            foreach (array_filter(explode(',', (string) $l['tags'])) as $t) {
                $tagCounts[$t] = ($tagCounts[$t] ?? 0) + 1;
            }
        }
        arsort($tagCounts);

        return Response::json(['data' => $links, 'tags' => $tagCounts]);
    }

    /** POST /api/links — global link, or target link when target_id is given. */
    public function storeGlobalLink(Request $req): Response
    {
        $body = $req->json();
        $targetId = null;
        if (isset($body['target_id']) && $body['target_id'] !== null && $body['target_id'] !== '') {
            if (!is_numeric($body['target_id'])) {
                throw HttpException::unprocessable('Помилка валідації', ['target_id' => 'Очікується ціле число']);
            }
            $targetId = (int) $body['target_id'];
            TargetRepository::assertExists($targetId);
        }
        $data = ['target_id' => $targetId] + Validator::validate($body, Schema::link());
        $row = $this->insert('links', $data);
        if ($targetId !== null) {
            $this->touchTarget($targetId);
        }
        return Response::json(['data' => $row], 201);
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    private function insert(string $entity, array $data): array
    {
        $cols = array_keys($data);
        $pdo = Database::get();
        $pdo->prepare(sprintf(
            'INSERT INTO %s (%s) VALUES (%s)',
            $entity,
            implode(', ', $cols),
            implode(', ', array_fill(0, count($cols), '?'))
        ))->execute(array_values($data));
        return $this->findItem($entity, (int) $pdo->lastInsertId());
    }

    /** @return array<string, mixed> */
    private function findItem(string $entity, int $id): array
    {
        // $entity is always one of the whitelisted table names (routes are static).
        $st = Database::get()->prepare("SELECT * FROM {$entity} WHERE id = ?");
        $st->execute([$id]);
        $row = $st->fetch();
        if (!$row) {
            throw HttpException::notFound('Запис не знайдено');
        }
        return $row;
    }

    private function touchTarget(int $targetId): void
    {
        Database::get()->prepare('UPDATE targets SET updated_at = CURRENT_TIMESTAMP WHERE id = ?')->execute([$targetId]);
    }
}
