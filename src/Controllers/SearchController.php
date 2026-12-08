<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\HttpException;
use App\Request;
use App\Response;

/**
 * GET /api/search?q=<query>&scope=all|targets|services|attacks|links|creds
 *
 * Uses MATCH ... AGAINST (boolean mode, prefix matching) and falls back to LIKE
 * for short / numeric queries (port "80", "AD", ...) or when FULLTEXT finds nothing.
 */
final class SearchController
{
    private const SCOPES = ['targets', 'services', 'attacks', 'links', 'creds'];
    private const LIMIT = 25;

    /** Per-scope SQL configuration. */
    private static function config(): array
    {
        return [
            'targets' => [
                'from'     => 'targets t',
                'select'   => "t.id, t.id AS target_id, t.name AS target_name, t.name AS title, t.platform, t.status, t.category,
                               t.ip_or_url, t.os, LEFT(t.notes, 4000) AS body",
                'fulltext' => 't.name, t.os, t.notes',
                'extra'    => ['t.ip_or_url', 't.category', 't.difficulty'],
                'like'     => ['t.name', 't.os', 't.notes', 't.ip_or_url', 't.category', 't.difficulty'],
            ],
            'services' => [
                'from'     => 'services s JOIN targets t ON t.id = s.target_id',
                'select'   => "s.id, s.target_id, t.name AS target_name, s.ip, s.port, s.protocol, s.state,
                               s.service_name, s.product, s.version,
                               CONCAT_WS(' ', s.extra_info, LEFT(CAST(s.nse_scripts AS CHAR), 4000)) AS body",
                'fulltext' => 's.service_name, s.product, s.version, s.extra_info',
                'extra'    => ['s.ip'],
                'like'     => ['s.service_name', 's.product', 's.version', 's.extra_info', 's.ip', 'CAST(s.nse_scripts AS CHAR)'],
                'numeric'  => 's.port',
            ],
            'attacks' => [
                'from'     => 'attacks a JOIN targets t ON t.id = a.target_id',
                'select'   => "a.id, a.target_id, t.name AS target_name, a.stage, a.attack_type, a.cve, a.success,
                               CONCAT_WS('\n', a.description, a.payload_or_cmd) AS body",
                'fulltext' => 'a.attack_type, a.cve, a.description, a.payload_or_cmd',
                'extra'    => [],
                'like'     => ['a.attack_type', 'a.cve', 'a.description', 'a.payload_or_cmd', 'a.stage'],
            ],
            'links' => [
                'from'     => 'links l LEFT JOIN targets t ON t.id = l.target_id',
                'select'   => "l.id, l.target_id, t.name AS target_name, l.url, l.title, l.link_type, l.tags,
                               l.notes AS body",
                'fulltext' => 'l.title, l.tags, l.notes, l.url',
                'extra'    => ['l.link_type'],
                'like'     => ['l.title', 'l.tags', 'l.notes', 'l.url', 'l.link_type'],
            ],
            'creds' => [
                // No FULLTEXT on credentials; secrets themselves are deliberately not searchable.
                'from'     => 'credentials c JOIN targets t ON t.id = c.target_id',
                'select'   => "c.id, c.target_id, t.name AS target_name, c.username, c.secret_type, c.service,
                               c.source, c.valid, CONCAT_WS(' ', c.username, c.service, c.source) AS body",
                'fulltext' => null,
                'extra'    => [],
                'like'     => ['c.username', 'c.service', 'c.source', 'c.secret_type'],
            ],
        ];
    }

    public function search(Request $req): Response
    {
        $q = trim((string) $req->queryString('q', ''));
        if ($q === '') {
            throw HttpException::badRequest('Параметр q обов\'язковий');
        }
        if (mb_strlen($q) > 200) {
            throw HttpException::unprocessable('Запит задовгий (максимум 200 символів)');
        }
        $scope = $req->queryString('scope', 'all');
        if ($scope !== 'all' && !in_array($scope, self::SCOPES, true)) {
            throw HttpException::unprocessable('Невідомий scope', ['scope' => 'all, ' . implode(', ', self::SCOPES)]);
        }

        $tokens = self::tokens($q);
        if (!$tokens) {
            throw HttpException::unprocessable('Запит не містить слів для пошуку');
        }
        $ftQuery = self::booleanQuery($tokens);
        $numeric = ctype_digit($q) ? (int) $q : null;
        // InnoDB is configured with innodb_ft_min_token_size=2; shorter or purely numeric
        // queries go straight to LIKE, which also matches substrings like "80" in "8080".
        $useFulltext = $ftQuery !== null && mb_strlen($q) >= 3 && $numeric === null;

        $results = [];
        $modes = [];
        $total = 0;
        foreach (self::config() as $name => $cfg) {
            if ($scope !== 'all' && $scope !== $name) {
                continue;
            }
            $rows = [];
            $mode = 'like';
            if ($useFulltext && $cfg['fulltext'] !== null) {
                $rows = $this->fulltext($cfg, $ftQuery, $tokens);
                $mode = 'fulltext';
            }
            if (!$rows) {
                $rows = $this->like($cfg, $tokens, $numeric);
                $mode = 'like';
            }
            foreach ($rows as &$r) {
                $r['snippet'] = self::snippet((string) ($r['body'] ?? ''), $tokens);
                unset($r['body'], $r['score']);
            }
            unset($r);
            $results[$name] = $rows;
            $modes[$name] = $mode;
            $total += count($rows);
        }

        return Response::json(['query' => $q, 'scope' => $scope, 'total' => $total, 'mode' => $modes, 'results' => $results]);
    }

    /** @param list<string> $tokens */
    private function fulltext(array $cfg, string $ftQuery, array $tokens): array
    {
        $args = [$ftQuery, $ftQuery];
        $extra = '';
        foreach ($cfg['extra'] as $col) {
            $extra .= " OR {$col} LIKE ?";
            $args[] = '%' . self::escapeLike(implode(' ', $tokens)) . '%';
        }
        $sql = "SELECT {$cfg['select']}, MATCH({$cfg['fulltext']}) AGAINST (? IN BOOLEAN MODE) AS score
                FROM {$cfg['from']}
                WHERE MATCH({$cfg['fulltext']}) AGAINST (? IN BOOLEAN MODE){$extra}
                ORDER BY score DESC
                LIMIT " . self::LIMIT;
        $st = Database::get()->prepare($sql);
        $st->execute($args);
        return $st->fetchAll();
    }

    /** @param list<string> $tokens */
    private function like(array $cfg, array $tokens, ?int $numeric): array
    {
        $groups = [];
        $args = [];
        foreach ($tokens as $t) {
            $ors = [];
            // Very short words ("AD", "LFI", "XSS") as substrings would match "admin", "header"...
            // so they are matched as whole words instead.
            $wholeWord = mb_strlen($t) <= 3 && preg_match('/^\p{L}+$/u', $t) === 1;
            foreach ($cfg['like'] as $col) {
                if ($wholeWord) {
                    $ors[] = "{$col} REGEXP ?";
                    $args[] = '\\b' . $t . '\\b';
                } else {
                    $ors[] = "{$col} LIKE ?";
                    $args[] = '%' . self::escapeLike($t) . '%';
                }
            }
            $groups[] = '(' . implode(' OR ', $ors) . ')';
        }
        $where = implode(' AND ', $groups);
        $order = '1';
        if ($numeric !== null && isset($cfg['numeric'])) {
            $where = "({$cfg['numeric']} = ?) OR ({$where})";
            array_unshift($args, $numeric);
            $order = "({$cfg['numeric']} = " . $numeric . ') DESC';
        }
        $sql = "SELECT {$cfg['select']} FROM {$cfg['from']} WHERE {$where} ORDER BY {$order}, t.updated_at DESC LIMIT " . self::LIMIT;
        $st = Database::get()->prepare($sql);
        $st->execute($args);
        return $st->fetchAll();
    }

    /** @return list<string> */
    private static function tokens(string $q): array
    {
        $parts = preg_split('/\s+/u', $q) ?: [];
        $out = [];
        foreach ($parts as $p) {
            // strip boolean-mode operators at the edges
            $p = trim($p, "+-<>()~*\"@'`");
            if ($p !== '' && !in_array($p, $out, true)) {
                $out[] = $p;
            }
        }
        return array_slice($out, 0, 8);
    }

    /**
     * Build a MySQL boolean-mode query requiring every token (prefix match).
     * Tokens with inner punctuation (CVE-2021-41773, 10.10.11.5, /etc/passwd) become phrases.
     *
     * @param list<string> $tokens
     */
    private static function booleanQuery(array $tokens): ?string
    {
        $terms = [];
        foreach ($tokens as $t) {
            $clean = str_replace(['"', '+', '<', '>', '(', ')', '~', '*', '@'], ' ', $t);
            $clean = trim($clean);
            if ($clean === '') {
                continue;
            }
            if (preg_match('/[^\p{L}\p{N}_]/u', $clean)) {
                $words = array_filter(preg_split('/[^\p{L}\p{N}_]+/u', $clean) ?: [], static fn ($w) => mb_strlen($w) >= 2);
                if ($words) {
                    $terms[] = '+"' . implode(' ', $words) . '"';
                }
            } elseif (mb_strlen($clean) >= 2) {
                $terms[] = '+' . $clean . '*';
            }
        }
        return $terms ? implode(' ', $terms) : null;
    }

    private static function escapeLike(string $s): string
    {
        return addcslashes($s, '\\%_');
    }

    /** ~160 chars of context around the first matching token. */
    private static function snippet(string $body, array $tokens): string
    {
        $body = trim(preg_replace('/\s+/u', ' ', $body) ?? $body);
        if ($body === '') {
            return '';
        }
        $pos = false;
        foreach ($tokens as $t) {
            $pos = mb_stripos($body, $t);
            if ($pos !== false) {
                break;
            }
        }
        $start = $pos === false ? 0 : max(0, $pos - 60);
        $snip = mb_substr($body, $start, 160);
        return ($start > 0 ? '…' : '') . $snip . (mb_strlen($body) > $start + 160 ? '…' : '');
    }
}
