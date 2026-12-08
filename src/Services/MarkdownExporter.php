<?php

declare(strict_types=1);

namespace App\Services;

/**
 * Renders a target card as a Markdown write-up.
 *
 * With $redact = true, credential secrets and flag values are masked everywhere in the
 * document — including where they were pasted into notes, payloads or NSE output.
 */
final class MarkdownExporter
{
    private const STAGE_TITLES = [
        'recon'            => 'Recon / Enumeration',
        'initial_access'   => 'Initial Access',
        'privesc'          => 'Privilege Escalation',
        'lateral_movement' => 'Lateral Movement',
        'post_exploit'     => 'Post Exploitation',
    ];

    /** @param array<string, mixed> $t output of TargetRepository::full() */
    public function export(array $t, bool $redact = false): string
    {
        $md = [];
        $md[] = '# ' . self::inline((string) $t['name']);
        $md[] = '';
        $md[] = '| Поле | Значення |';
        $md[] = '|---|---|';
        foreach ([
            'Платформа'  => $t['platform'],
            'IP / URL'   => $t['ip_or_url'] !== null ? '`' . self::cell((string) $t['ip_or_url']) . '`' : null,
            'ОС'         => $t['os'],
            'Складність' => $t['difficulty'],
            'Категорія'  => $t['category'],
            'Статус'     => $t['status'],
            'Створено'   => $t['created_at'],
            'Оновлено'   => $t['updated_at'],
        ] as $k => $v) {
            if ($v !== null && $v !== '') {
                $md[] = "| {$k} | " . (str_starts_with((string) $v, '`') ? $v : self::cell((string) $v)) . ' |';
            }
        }
        $md[] = '';

        // --- Flags ---------------------------------------------------------------
        if ($t['flags']) {
            $md[] = '## 🚩 Прапори';
            $md[] = '';
            $md[] = '| Тип | Значення | Отримано |';
            $md[] = '|---|---|---|';
            foreach ($t['flags'] as $f) {
                $value = $redact ? self::maskFlag((string) $f['value']) : (string) $f['value'];
                $md[] = sprintf('| %s | `%s` | %s |', $f['flag_type'], self::cell($value), $f['captured_at']);
            }
            $md[] = '';
        }

        // --- Notes ---------------------------------------------------------------
        if (trim((string) $t['notes']) !== '') {
            $md[] = '## 📝 Нотатки';
            $md[] = '';
            $md[] = rtrim((string) $t['notes']);
            $md[] = '';
        }

        // --- Services ------------------------------------------------------------
        $services = array_values(array_filter($t['services'], static fn (array $s): bool => $s['protocol'] !== 'host'));
        $hostScripts = array_values(array_filter($t['services'], static fn (array $s): bool => $s['protocol'] === 'host'));
        if ($services) {
            $md[] = '## 🔌 Порти та сервіси';
            $md[] = '';
            $md[] = '| IP | Порт | Стан | Сервіс | Продукт / Версія | Додатково |';
            $md[] = '|---|---|---|---|---|---|';
            foreach ($services as $s) {
                $md[] = sprintf(
                    '| %s | %d/%s | %s | %s | %s | %s |',
                    self::cell((string) $s['ip']),
                    $s['port'],
                    $s['protocol'],
                    $s['state'],
                    self::cell((string) $s['service_name']),
                    self::cell(trim($s['product'] . ' ' . $s['version'])),
                    self::cell((string) $s['extra_info'])
                );
            }
            $md[] = '';

            $withScripts = array_filter([...$services, ...$hostScripts], static fn (array $s): bool => !empty($s['nse_scripts']));
            if ($withScripts) {
                $md[] = '### NSE-скрипти';
                $md[] = '';
                foreach ($withScripts as $s) {
                    foreach ($s['nse_scripts'] as $script) {
                        $label = $s['protocol'] === 'host' ? 'host' : "{$s['port']}/{$s['protocol']}";
                        $md[] = sprintf('**%s** — `%s`', $label, self::inline((string) ($script['id'] ?? '')));
                        $md[] = '';
                        $md[] = self::fence((string) ($script['output'] ?? ''));
                        $md[] = '';
                    }
                }
            }
        }

        // --- Web paths -----------------------------------------------------------
        if ($t['web_paths']) {
            $md[] = '## 🌐 Web-шляхи';
            $md[] = '';
            $md[] = '| Інструмент | Код | Розмір | URL | Інфо |';
            $md[] = '|---|---|---|---|---|';
            foreach ($t['web_paths'] as $w) {
                $md[] = sprintf(
                    '| %s | %s | %s | `%s` | %s |',
                    $w['tool'],
                    $w['status_code'] ?? '',
                    $w['content_length'] ?? '',
                    self::cell((string) $w['url']),
                    self::cell((string) $w['template_or_info'])
                );
            }
            $md[] = '';
        }

        // --- Attacks by stage ----------------------------------------------------
        if ($t['attacks']) {
            $md[] = '## ⚔️ Хід атаки';
            $md[] = '';
            $byStage = [];
            foreach ($t['attacks'] as $a) {
                $byStage[$a['stage']][] = $a;
            }
            foreach (self::STAGE_TITLES as $stage => $title) {
                if (empty($byStage[$stage])) {
                    continue;
                }
                $md[] = "### {$title}";
                $md[] = '';
                foreach ($byStage[$stage] as $a) {
                    $head = '#### ' . ($a['success'] ? '✅ ' : '❌ ') . self::inline((string) $a['attack_type']);
                    if ($a['cve']) {
                        $head .= ' — ' . self::inline((string) $a['cve']);
                    }
                    $md[] = $head;
                    $md[] = '';
                    if (trim((string) $a['description']) !== '') {
                        $md[] = rtrim((string) $a['description']);
                        $md[] = '';
                    }
                    if (trim((string) $a['payload_or_cmd']) !== '') {
                        $md[] = self::fence((string) $a['payload_or_cmd'], 'bash');
                        $md[] = '';
                    }
                }
            }
        }

        // --- Credentials ---------------------------------------------------------
        if ($t['credentials']) {
            $md[] = '## 🔑 Облікові дані';
            $md[] = '';
            $md[] = '| Користувач | Секрет | Тип | Сервіс | Джерело | Валідні |';
            $md[] = '|---|---|---|---|---|---|';
            foreach ($t['credentials'] as $c) {
                $secret = $redact ? self::mask((string) $c['secret']) : (string) $c['secret'];
                $md[] = sprintf(
                    '| %s | `%s` | %s | %s | %s | %s |',
                    self::cell((string) $c['username']),
                    self::cell($secret),
                    $c['secret_type'],
                    self::cell((string) $c['service']),
                    self::cell((string) $c['source']),
                    $c['valid'] ? '✅' : '❌'
                );
            }
            $md[] = '';
        }

        // --- Links ---------------------------------------------------------------
        if ($t['links']) {
            $md[] = '## 🔗 Посилання';
            $md[] = '';
            foreach ($t['links'] as $l) {
                $title = self::inline((string) ($l['title'] ?: $l['url']));
                $tags = $l['tags'] ? ' ' . implode(' ', array_map(static fn ($x) => '`#' . $x . '`', explode(',', (string) $l['tags']))) : '';
                $line = sprintf('- [%s](<%s>) _(%s)_%s', str_replace([']', '['], ['\]', '\['], $title), str_replace('>', '%3E', (string) $l['url']), $l['link_type'], $tags);
                if ($l['notes']) {
                    $line .= ' — ' . self::inline((string) $l['notes']);
                }
                $md[] = $line;
            }
            $md[] = '';
        }

        // --- Import history ------------------------------------------------------
        if ($t['imports']) {
            $md[] = '## 📥 Імпортовані скани';
            $md[] = '';
            foreach ($t['imports'] as $i) {
                $md[] = sprintf('- `%s` (%s) — %d записів, %s', self::cell((string) $i['filename']), $i['parser_type'], $i['items_imported'], $i['imported_at']);
            }
            $md[] = '';
        }

        $md[] = '---';
        $md[] = '_Згенеровано ctf-vault-web ' . gmdate('Y-m-d H:i') . ' UTC' . ($redact ? ' · чутливі дані замасковано' : '') . '_';
        $out = implode("\n", $md) . "\n";

        if ($redact) {
            $out = $this->scrub($out, $t);
        }
        return $out;
    }

    /**
     * Replace every known secret / flag value anywhere in the document.
     *
     * @param array<string, mixed> $t
     */
    private function scrub(string $out, array $t): string
    {
        $map = [];
        foreach ($t['credentials'] as $c) {
            $s = (string) $c['secret'];
            if (mb_strlen($s) >= 4) {
                $map[$s] = self::mask($s);
            }
        }
        foreach ($t['flags'] as $f) {
            $v = (string) $f['value'];
            if (mb_strlen($v) >= 4) {
                $map[$v] = self::maskFlag($v);
            }
        }
        // longest first so a secret containing another secret is masked whole
        uksort($map, static fn (string $a, string $b): int => strlen($b) <=> strlen($a));
        return $map ? strtr($out, $map) : $out;
    }

    private static function mask(string $secret): string
    {
        return $secret === '' ? '' : '********';
    }

    /** HTB{abc...} -> HTB{********}; bare hex flags -> ******** */
    private static function maskFlag(string $flag): string
    {
        if (preg_match('/^([A-Za-z0-9_]{1,20})\{.*\}$/s', $flag, $m)) {
            return $m[1] . '{********}';
        }
        return '********';
    }

    /** Escape a value for a Markdown table cell. */
    private static function cell(string $s): string
    {
        $s = str_replace(["\r\n", "\r", "\n"], '<br>', trim($s));
        return str_replace('|', '\|', $s);
    }

    /** Single-line inline text. */
    private static function inline(string $s): string
    {
        return trim(preg_replace('/\s+/u', ' ', $s) ?? $s);
    }

    /** Code block whose fence is longer than any backtick run inside the content. */
    private static function fence(string $code, string $lang = ''): string
    {
        $longest = 0;
        if (preg_match_all('/`+/', $code, $m)) {
            foreach ($m[0] as $run) {
                $longest = max($longest, strlen($run));
            }
        }
        $f = str_repeat('`', max(3, $longest + 1));
        return $f . $lang . "\n" . rtrim($code, "\n") . "\n" . $f;
    }
}
