<?php

declare(strict_types=1);

namespace App\Parsers;

/**
 * Resolves a parser by name, or detects the format from file name + content.
 */
final class ParserFactory
{
    public const NAMES = ['nmap_xml', 'nmap_json', 'ffuf', 'nuclei'];

    public static function create(string $name): ParserInterface
    {
        return match ($name) {
            'nmap_xml'  => new NmapXmlParser(),
            'nmap_json' => new NmapJsonParser(),
            'ffuf'      => new FfufJsonParser(),
            'nuclei'    => new NucleiJsonlParser(),
            default     => throw new ParserException('Невідомий парсер: ' . $name),
        };
    }

    public static function detect(string $filename, string $content): string
    {
        $head = ltrim(substr($content, 0, 8192), "\xEF\xBB\xBF \t\r\n");
        $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));

        if ($head === '') {
            throw new ParserException('Порожній файл');
        }
        if ($head[0] === '<' || $ext === 'xml') {
            return 'nmap_xml';
        }

        if ($head[0] === '{' || $head[0] === '[') {
            // Peek at the start without decoding the whole file.
            if (preg_match('/"(template-id|templateID)"\s*:/', $head)) {
                return 'nuclei';
            }
            if (preg_match('/"commandline"\s*:/', $head) || preg_match('/"results"\s*:\s*\[/', $head) && preg_match('/"config"\s*:/', $content)) {
                return 'ffuf';
            }
            // The ffuf "results" key may come after a big config block — check the whole JSON.
            if ($ext === 'json' && $head[0] === '{') {
                $data = json_decode($content, true);
                if (is_array($data) && isset($data['results']) && is_array($data['results']) && !isset($data['nmaprun'])) {
                    return 'ffuf';
                }
            }
            return 'nmap_json';
        }

        if ($ext === 'jsonl' && str_contains($head, 'template-id')) {
            return 'nuclei';
        }
        if (preg_match('/^\S+\s*->\s*\[/m', $head)) {
            return 'nmap_json';
        }
        throw new ParserException('Не вдалося визначити формат файлу. Оберіть парсер вручну.');
    }
}
