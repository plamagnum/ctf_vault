<?php

declare(strict_types=1);

namespace App\Parsers;

/**
 * nuclei -jsonl (one JSON object per line). Also accepts the -json-export array form.
 *
 * Every finding becomes a web_paths row (tool = nuclei). Findings with severity
 * medium/high/critical are additionally emitted as attacks (de-duplicated on import).
 */
final class NucleiJsonlParser extends AbstractParser
{
    private const ATTACK_SEVERITIES = ['medium', 'high', 'critical'];

    /** nuclei tag -> attack_type label */
    private const TAG_TYPES = [
        'sqli' => 'SQLi', 'lfi' => 'LFI', 'rfi' => 'RFI', 'rce' => 'RCE', 'xss' => 'XSS', 'ssrf' => 'SSRF',
        'xxe' => 'XXE', 'ssti' => 'SSTI', 'traversal' => 'Path Traversal', 'deserialization' => 'Deserialization',
        'default-login' => 'Default Credentials', 'auth-bypass' => 'Auth Bypass', 'idor' => 'IDOR',
        'redirect' => 'Open Redirect', 'takeover' => 'Subdomain Takeover', 'injection' => 'Injection',
        'upload' => 'File Upload', 'exposure' => 'Exposure', 'misconfig' => 'Misconfiguration',
    ];

    public function name(): string
    {
        return 'nuclei';
    }

    public function parse(string $rawContent): array
    {
        $result = $this->emptyResult();
        $raw = self::clean($rawContent);
        if ($raw === '') {
            throw new ParserException('Порожній файл');
        }

        $records = [];
        $bad = 0;
        if ($raw[0] === '[') {
            $decoded = json_decode($raw, true, 512);
            if (!is_array($decoded)) {
                throw new ParserException('Некоректний nuclei JSON-масив: ' . json_last_error_msg());
            }
            $records = $decoded;
        } else {
            foreach (preg_split('/\r?\n/', $raw) ?: [] as $line) {
                $line = trim($line);
                if ($line === '') {
                    continue;
                }
                $rec = json_decode($line, true, 512);
                is_array($rec) ? $records[] = $rec : $bad++;
            }
        }

        $found = 0;
        foreach ($records as $rec) {
            if (!is_array($rec)) {
                $bad++;
                continue;
            }
            $templateId = self::str($rec['template-id'] ?? $rec['templateID'] ?? $rec['template_id'] ?? null, 200);
            if ($templateId === null) {
                $bad++;
                continue;
            }
            $found++;
            $info = is_array($rec['info'] ?? null) ? $rec['info'] : [];
            $name = self::str($info['name'] ?? null, 500) ?? $templateId;
            $severity = strtolower(self::str($info['severity'] ?? null, 20) ?? 'unknown');
            $matched = self::str($rec['matched-at'] ?? $rec['matched'] ?? $rec['host'] ?? $rec['url'] ?? null, 1024) ?? '';
            if ($matched === '') {
                $bad++;
                continue;
            }

            $extracted = is_array($rec['extracted-results'] ?? null)
                ? implode(', ', array_filter(array_map('strval', array_filter($rec['extracted-results'], 'is_scalar'))))
                : '';
            $matcher = self::str($rec['matcher-name'] ?? null, 100);

            $infoLine = "[{$severity}] {$templateId}: {$name}"
                . ($matcher ? " (matcher: {$matcher})" : '')
                . ($extracted !== '' ? ' → ' . mb_substr($extracted, 0, 300) : '');

            $result['web_paths'][] = [
                'url'              => $matched,
                'status_code'      => null,
                'content_length'   => null,
                'tool'             => 'nuclei',
                'template_or_info' => $infoLine,
            ];

            if (!in_array($severity, self::ATTACK_SEVERITIES, true)) {
                continue;
            }

            $tags = $info['tags'] ?? [];
            $tags = is_array($tags) ? $tags : explode(',', (string) $tags);
            $tags = array_map(static fn ($t): string => strtolower(trim((string) $t)), $tags);

            $cveIds = $info['classification']['cve-id'] ?? null;
            $cve = null;
            if (is_array($cveIds) && $cveIds) {
                $cve = strtoupper((string) reset($cveIds));
            } elseif (is_string($cveIds) && $cveIds !== '') {
                $cve = strtoupper($cveIds);
            }
            $cve ??= self::findCve($templateId, $name);
            $cve = $cve !== null ? mb_substr($cve, 0, 32) : null;

            $type = null;
            foreach (self::TAG_TYPES as $tag => $label) {
                if (in_array($tag, $tags, true)) {
                    $type = $label;
                    break;
                }
            }
            $type ??= $cve !== null ? 'CVE' : 'Nuclei finding';

            $refs = $info['reference'] ?? [];
            $refs = is_array($refs) ? array_slice(array_filter($refs, 'is_string'), 0, 5) : [(string) $refs];

            $description = implode("\n", array_filter([
                '[' . strtoupper($severity) . "] {$name}",
                "Template: {$templateId}",
                "Matched at: {$matched}",
                $matcher ? "Matcher: {$matcher}" : null,
                $extracted !== '' ? 'Extracted: ' . mb_substr($extracted, 0, 1000) : null,
                $refs ? 'References: ' . implode(' ', $refs) : null,
            ]));

            $curl = self::str($rec['curl-command'] ?? null, 65_535);
            $result['attacks'][] = [
                'stage'          => 'recon',
                'attack_type'    => mb_substr($type, 0, 100),
                'cve'            => $cve,
                'description'    => $description,
                'payload_or_cmd' => $curl ?? sprintf('nuclei -u %s -id %s', $matched, $templateId),
                'success'        => 0,
            ];
        }

        if ($found === 0) {
            throw new ParserException(
                'Не знайдено жодного запису nuclei (очікується JSONL із полем "template-id"; запускайте nuclei -jsonl -o file.jsonl)'
            );
        }
        if ($bad) {
            $result['warnings'][] = "Пропущено некоректних рядків: {$bad}";
        }
        return $result;
    }
}
