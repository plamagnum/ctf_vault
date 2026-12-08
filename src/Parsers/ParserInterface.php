<?php

declare(strict_types=1);

namespace App\Parsers;

/**
 * Every scanner parser turns raw file content into one normalised structure:
 *
 * [
 *   'parser'    => 'nmap_xml' | 'nmap_json' | 'ffuf' | 'nuclei',
 *   'hosts'     => [['ip' => string, 'hostname' => ?string, 'os' => ?string], ...],
 *   'services'  => [['ip', 'port', 'protocol', 'state', 'service_name', 'service_guess' (bool),
 *                    'product', 'version', 'extra_info', 'nse_scripts' => [['id','output'], ...]], ...],
 *   'web_paths' => [['url', 'status_code', 'content_length', 'tool', 'template_or_info'], ...],
 *   'attacks'   => [['stage', 'attack_type', 'cve', 'description', 'payload_or_cmd', 'success'], ...],
 *   'warnings'  => [string, ...],
 * ]
 *
 * Implementations throw ParserException when the content cannot be understood at all.
 */
interface ParserInterface
{
    /** Short machine name, e.g. "nmap_xml". */
    public function name(): string;

    /**
     * @return array{parser: string, hosts: list<array<string, mixed>>, services: list<array<string, mixed>>,
     *               web_paths: list<array<string, mixed>>, attacks: list<array<string, mixed>>, warnings: list<string>}
     * @throws ParserException
     */
    public function parse(string $rawContent): array;
}
