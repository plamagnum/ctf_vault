<?php

declare(strict_types=1);

namespace App\Parsers;

/**
 * Shared helpers for result building and value normalisation.
 */
abstract class AbstractParser implements ParserInterface
{
    /** @return array{parser: string, hosts: list<array<string, mixed>>, services: list<array<string, mixed>>, web_paths: list<array<string, mixed>>, attacks: list<array<string, mixed>>, warnings: list<string>} */
    protected function emptyResult(): array
    {
        return [
            'parser'    => $this->name(),
            'hosts'     => [],
            'services'  => [],
            'web_paths' => [],
            'attacks'   => [],
            'warnings'  => [],
        ];
    }

    /** Strip a UTF-8 BOM and surrounding whitespace. */
    protected static function clean(string $raw): string
    {
        if (str_starts_with($raw, "\xEF\xBB\xBF")) {
            $raw = substr($raw, 3);
        }
        return trim($raw);
    }

    /** Trimmed string or null; truncated to $max characters. */
    protected static function str(mixed $v, int $max = 255): ?string
    {
        if ($v === null || is_array($v) || is_object($v)) {
            return null;
        }
        $s = trim((string) $v);
        if ($s === '') {
            return null;
        }
        if (!mb_check_encoding($s, 'UTF-8')) {
            $s = mb_convert_encoding($s, 'UTF-8', 'ISO-8859-1');
        }
        return mb_strlen($s) > $max ? mb_substr($s, 0, $max) : $s;
    }

    protected static function int(mixed $v): ?int
    {
        if (is_int($v)) {
            return $v;
        }
        if (is_float($v)) {
            return (int) $v;
        }
        if (is_string($v) && preg_match('/^\s*\d+\s*$/', $v)) {
            return (int) $v;
        }
        return null;
    }

    /**
     * @param list<array{id: string, output: string}>|null $scripts
     * @return array<string, mixed>
     */
    protected static function service(
        string $ip,
        int $port,
        string $protocol = 'tcp',
        string $state = 'open',
        ?string $name = null,
        bool $guess = false,
        ?string $product = null,
        ?string $version = null,
        ?string $extra = null,
        ?array $scripts = null,
    ): array {
        return [
            'ip'            => mb_substr($ip, 0, 45),
            'port'          => $port,
            'protocol'      => strtolower(mb_substr($protocol ?: 'tcp', 0, 10)),
            'state'         => strtolower(mb_substr($state ?: 'open', 0, 20)),
            'service_name'  => self::str($name, 100),
            'service_guess' => $guess,
            'product'       => self::str($product),
            'version'       => self::str($version),
            'extra_info'    => self::str($extra, 65_535),
            'nse_scripts'   => $scripts ?: null,
        ];
    }

    /** First CVE id found in the given strings, upper-cased. */
    protected static function findCve(string ...$haystacks): ?string
    {
        foreach ($haystacks as $h) {
            if (preg_match('/CVE-\d{4}-\d{4,7}/i', $h, $m)) {
                return strtoupper($m[0]);
            }
        }
        return null;
    }
}
