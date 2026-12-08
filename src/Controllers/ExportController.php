<?php

declare(strict_types=1);

namespace App\Controllers;

use App\HttpException;
use App\Request;
use App\Response;
use App\Services\MarkdownExporter;
use App\Services\TargetRepository;

/**
 * GET /api/targets/{id}/export?format=md&redact=0|1
 */
final class ExportController
{
    public function export(Request $req, array $params): Response
    {
        $format = $req->queryString('format', 'md');
        if ($format !== 'md') {
            throw HttpException::unprocessable('Підтримується лише format=md', ['format' => 'md']);
        }
        $redact = in_array($req->queryString('redact', '0'), ['1', 'true', 'yes'], true);

        $target = TargetRepository::full($params['id']);
        $markdown = (new MarkdownExporter())->export($target, $redact);

        $base = preg_replace('/[^A-Za-z0-9._-]+/', '_', (string) $target['name']) ?: 'target';
        $base = trim($base, '._') ?: 'target';
        $utf8Name = rawurlencode($target['name'] . '.md');
        $asciiName = $base . '.md';

        return new Response(200, $markdown, [
            'Content-Type'        => 'text/markdown; charset=utf-8',
            'Content-Disposition' => sprintf('attachment; filename="%s"; filename*=UTF-8\'\'%s', $asciiName, $utf8Name),
        ]);
    }
}
