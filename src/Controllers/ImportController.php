<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\HttpException;
use App\Parsers\ParserException;
use App\Parsers\ParserFactory;
use App\Request;
use App\Response;
use App\Services\TargetRepository;
use PDO;

/**
 * POST /api/targets/{id}/import  (multipart/form-data: file, parser=auto|nmap_xml|nmap_json|ffuf|nuclei)
 *
 * All writes are idempotent: services and web paths are upserted on their unique keys,
 * so a detailed `-sV -sC` scan enriches an earlier `-p-` sweep instead of duplicating it.
 */
final class ImportController
{
    private const MAX_BYTES = 50 * 1024 * 1024;

    public function import(Request $req, array $params): Response
    {
        $targetId = $params['id'];
        $target = TargetRepository::find($targetId);

        $file = $req->files['file'] ?? null;
        if (!is_array($file) || is_array($file['error'] ?? null)) {
            throw HttpException::badRequest('Очікується одне поле "file" (multipart/form-data)');
        }
        $this->assertUploadOk((int) $file['error']);
        if ((int) $file['size'] > self::MAX_BYTES) {
            throw new HttpException(413, 'Файл більший за 50 МБ');
        }
        if (!is_uploaded_file((string) $file['tmp_name'])) {
            throw HttpException::badRequest('Файл не завантажено');
        }

        $filename = mb_substr(basename(str_replace('\\', '/', (string) $file['name'])), 0, 255) ?: 'upload';
        $content = (string) file_get_contents((string) $file['tmp_name']);

        $parserName = is_string($req->post['parser'] ?? null) ? trim($req->post['parser']) : 'auto';
        if ($parserName === '' ) {
            $parserName = 'auto';
        }
        if ($parserName !== 'auto' && !in_array($parserName, ParserFactory::NAMES, true)) {
            throw HttpException::unprocessable('Невідомий парсер', ['parser' => 'auto, ' . implode(', ', ParserFactory::NAMES)]);
        }

        try {
            $detected = $parserName === 'auto' ? ParserFactory::detect($filename, $content) : $parserName;
            $parsed = ParserFactory::create($detected)->parse($content);
        } catch (ParserException $e) {
            throw HttpException::unprocessable($e->getMessage(), ['parser' => $parserName]);
        }
        unset($content);

        $stats = Database::transaction(fn (PDO $pdo): array => $this->persist($pdo, $target, $filename, $parsed));

        return Response::json(['data' => $stats], 201);
    }

    /**
     * @param array<string, mixed> $target
     * @param array<string, mixed> $parsed
     * @return array<string, mixed>
     */
    private function persist(PDO $pdo, array $target, string $filename, array $parsed): array
    {
        $targetId = (int) $target['id'];
        $stats = [
            'parser'         => $parsed['parser'],
            'filename'       => $filename,
            'hosts'          => count($parsed['hosts']),
            'services'       => ['inserted' => 0, 'updated' => 0, 'unchanged' => 0],
            'web_paths'      => ['inserted' => 0, 'updated' => 0, 'unchanged' => 0],
            'attacks'        => ['inserted' => 0, 'skipped' => 0],
            'target_updated' => [],
            'warnings'       => $parsed['warnings'],
        ];

        // --- services -----------------------------------------------------------
        $svcSql = static fn (bool $guess): string => '
            INSERT INTO services (target_id, ip, port, protocol, state, service_name, product, version, extra_info, nse_scripts)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
                state        = VALUES(state),
                service_name = ' . ($guess
                    // a guessed name (nmap "table" lookup / bare port list) never overrides a probed one
                    ? 'COALESCE(service_name, VALUES(service_name))'
                    : 'COALESCE(VALUES(service_name), service_name)') . ',
                product      = COALESCE(VALUES(product), product),
                version      = COALESCE(VALUES(version), version),
                extra_info   = COALESCE(VALUES(extra_info), extra_info),
                nse_scripts  = COALESCE(VALUES(nse_scripts), nse_scripts)';
        $stProbed = $pdo->prepare($svcSql(false));
        $stGuess = $pdo->prepare($svcSql(true));
        $stScripts = $pdo->prepare(
            'SELECT nse_scripts FROM services WHERE target_id = ? AND ip = ? AND port = ? AND protocol = ?'
        );

        foreach ($parsed['services'] as $s) {
            $scripts = $s['nse_scripts'];
            if ($scripts) {
                // merge NSE output by script id with what an earlier scan stored
                $stScripts->execute([$targetId, $s['ip'], $s['port'], $s['protocol']]);
                $existing = $stScripts->fetchColumn();
                $merged = [];
                foreach ($existing ? (json_decode((string) $existing, true) ?: []) : [] as $old) {
                    if (isset($old['id'])) {
                        $merged[$old['id']] = $old;
                    }
                }
                foreach ($scripts as $new) {
                    $merged[$new['id']] = $new;
                }
                $scripts = array_values($merged);
            }
            $st = $s['service_guess'] ? $stGuess : $stProbed;
            $st->execute([
                $targetId, $s['ip'], $s['port'], $s['protocol'], $s['state'],
                $s['service_name'], $s['product'], $s['version'], $s['extra_info'],
                $scripts ? json_encode($scripts, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) : null,
            ]);
            $this->count($stats['services'], $st->rowCount());
        }

        // --- web paths ----------------------------------------------------------
        $stFfuf = $pdo->prepare('
            INSERT INTO web_paths (target_id, url, status_code, content_length, tool, template_or_info)
            VALUES (?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
                url              = VALUES(url),
                status_code      = COALESCE(VALUES(status_code), status_code),
                content_length   = COALESCE(VALUES(content_length), content_length),
                template_or_info = COALESCE(VALUES(template_or_info), template_or_info)');
        // Several nuclei templates can match the same URL: append new findings instead of overwriting.
        $stAppend = $pdo->prepare("
            INSERT INTO web_paths (target_id, url, status_code, content_length, tool, template_or_info)
            VALUES (?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
                status_code      = COALESCE(VALUES(status_code), status_code),
                content_length   = COALESCE(VALUES(content_length), content_length),
                template_or_info = CASE
                    WHEN template_or_info IS NULL THEN VALUES(template_or_info)
                    WHEN VALUES(template_or_info) IS NULL THEN template_or_info
                    WHEN LOCATE(VALUES(template_or_info), template_or_info) > 0 THEN template_or_info
                    ELSE CONCAT(template_or_info, '\n', VALUES(template_or_info))
                END");

        foreach ($parsed['web_paths'] as $w) {
            $st = $w['tool'] === 'nuclei' ? $stAppend : $stFfuf;
            $st->execute([$targetId, $w['url'], $w['status_code'], $w['content_length'], $w['tool'], $w['template_or_info']]);
            $this->count($stats['web_paths'], $st->rowCount());
        }

        // --- attacks (nuclei medium+) ------------------------------------------
        $stExists = $pdo->prepare('SELECT 1 FROM attacks WHERE target_id = ? AND attack_type = ? AND description = ? LIMIT 1');
        $stAttack = $pdo->prepare(
            'INSERT INTO attacks (target_id, stage, attack_type, cve, description, payload_or_cmd, success) VALUES (?, ?, ?, ?, ?, ?, ?)'
        );
        foreach ($parsed['attacks'] as $a) {
            $stExists->execute([$targetId, $a['attack_type'], $a['description']]);
            if ($stExists->fetchColumn()) {
                $stats['attacks']['skipped']++;
                continue;
            }
            $stAttack->execute([$targetId, $a['stage'], $a['attack_type'], $a['cve'], $a['description'], $a['payload_or_cmd'], $a['success']]);
            $stats['attacks']['inserted']++;
        }

        // --- fill empty target metadata from host info --------------------------
        $updates = [];
        $hosts = array_values(array_filter($parsed['hosts'], static fn (array $h): bool => ($h['ip'] ?? '') !== ''));
        if (empty($target['ip_or_url']) && count($hosts) === 1) {
            $updates['ip_or_url'] = $hosts[0]['ip'];
        }
        if (empty($target['os'])) {
            foreach ($parsed['hosts'] as $h) {
                if (!empty($h['os'])) {
                    $updates['os'] = mb_substr((string) $h['os'], 0, 120);
                    break;
                }
            }
        }
        if ($updates) {
            $sets = implode(', ', array_map(static fn (string $c): string => "{$c} = ?", array_keys($updates)));
            $pdo->prepare("UPDATE targets SET {$sets} WHERE id = ?")->execute([...array_values($updates), $targetId]);
            $stats['target_updated'] = $updates;
        }
        $pdo->prepare('UPDATE targets SET updated_at = CURRENT_TIMESTAMP WHERE id = ?')->execute([$targetId]);

        $total = $stats['services']['inserted'] + $stats['services']['updated']
            + $stats['web_paths']['inserted'] + $stats['web_paths']['updated']
            + $stats['attacks']['inserted'];
        $pdo->prepare('INSERT INTO scan_imports (target_id, filename, parser_type, items_imported) VALUES (?, ?, ?, ?)')
            ->execute([$targetId, $filename, $parsed['parser'], $total]);
        $stats['items_imported'] = $total;
        $stats['import_id'] = (int) $pdo->lastInsertId();

        return $stats;
    }

    /** MySQL affected rows for INSERT ... ON DUPLICATE KEY UPDATE: 1 = insert, 2 = update, 0 = unchanged. */
    private function count(array &$bucket, int $affected): void
    {
        match ($affected) {
            1       => $bucket['inserted']++,
            0       => $bucket['unchanged']++,
            default => $bucket['updated']++,
        };
    }

    private function assertUploadOk(int $code): void
    {
        $msg = match ($code) {
            UPLOAD_ERR_OK         => null,
            UPLOAD_ERR_INI_SIZE,
            UPLOAD_ERR_FORM_SIZE  => 'Файл перевищує ліміт 50 МБ',
            UPLOAD_ERR_PARTIAL    => 'Файл завантажено частково',
            UPLOAD_ERR_NO_FILE    => 'Файл не передано',
            default               => 'Помилка завантаження файлу (код ' . $code . ')',
        };
        if ($msg !== null) {
            throw new HttpException(in_array($code, [UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE], true) ? 413 : 400, $msg);
        }
    }
}
