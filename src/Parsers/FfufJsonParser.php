<?php

declare(strict_types=1);

namespace App\Parsers;

/**
 * ffuf -of json output: {"commandline": "...", "results": [{url, status, length, words, lines, redirectlocation, input}]}
 */
final class FfufJsonParser extends AbstractParser
{
    public function name(): string
    {
        return 'ffuf';
    }

    public function parse(string $rawContent): array
    {
        $result = $this->emptyResult();
        $raw = self::clean($rawContent);
        if ($raw === '') {
            throw new ParserException('Порожній файл');
        }
        try {
            $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new ParserException('Некоректний ffuf JSON: ' . $e->getMessage());
        }
        if (!is_array($data) || !array_key_exists('results', $data) || !is_array($data['results'])) {
            throw new ParserException('Це не звіт ffuf: відсутній масив "results" (запускайте ffuf з -of json -o file.json)');
        }

        $skipped = 0;
        foreach ($data['results'] as $r) {
            if (!is_array($r) || !is_string($r['url'] ?? null) || $r['url'] === '') {
                $skipped++;
                continue;
            }
            $info = [];
            if (is_array($r['input'] ?? null)) {
                foreach ($r['input'] as $k => $v) {
                    // ffuf adds FFUFHASH to inputs; it is noise for a write-up
                    if ($k !== 'FFUFHASH' && is_scalar($v)) {
                        $info[] = "{$k}=" . $v;
                    }
                }
            }
            if (isset($r['words'])) {
                $info[] = 'words=' . (int) $r['words'];
            }
            if (isset($r['lines'])) {
                $info[] = 'lines=' . (int) $r['lines'];
            }
            if (!empty($r['content-type'])) {
                $info[] = 'type=' . $r['content-type'];
            }
            if (!empty($r['redirectlocation'])) {
                $info[] = '→ ' . $r['redirectlocation'];
            }

            $status = self::int($r['status'] ?? null);
            $length = self::int($r['length'] ?? null);
            $result['web_paths'][] = [
                'url'              => mb_substr($r['url'], 0, 1024),
                'status_code'      => $status !== null && $status <= 65535 ? $status : null,
                'content_length'   => $length,
                'tool'             => 'ffuf',
                'template_or_info' => $info ? implode(' | ', $info) : null,
            ];
        }
        if ($skipped) {
            $result['warnings'][] = "Пропущено записів без URL: {$skipped}";
        }
        if (!$result['web_paths']) {
            $result['warnings'][] = 'ffuf-звіт не містить результатів';
        }
        return $result;
    }
}
