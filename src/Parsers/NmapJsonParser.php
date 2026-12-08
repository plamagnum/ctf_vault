<?php

declare(strict_types=1);

namespace App\Parsers;

/**
 * JSON port-scan reports. Schema is detected automatically:
 *
 *  1. Nmap XML converted to JSON (jc --xml / xmltodict, xmljson badgerfish/gdata/abdera,
 *     xml2json): {"nmaprun": {"host": {...} | [...]}}, attributes as "@addr" or "addr".
 *  2. naabu -json (JSON lines): {"host": "...", "ip": "1.2.3.4", "port": 80, "protocol": "tcp"}
 *     (older versions: "port": {"Port": 80, "Protocol": 0, "TLS": false}).
 *  3. masscan -oJ / rustscan-style host lists:
 *     [{"ip": "1.2.3.4", "ports": [{"port": 80, "proto": "tcp", "status": "open", "service": {...}}]}]
 *     [{"ip": "1.2.3.4", "ports": [22, 80]}]   or   {"1.2.3.4": [22, 80]}
 *  4. rustscan greppable text (-g): "10.10.10.5 -> [22,80]".
 */
final class NmapJsonParser extends AbstractParser
{
    public function name(): string
    {
        return 'nmap_json';
    }

    public function parse(string $rawContent): array
    {
        $result = $this->emptyResult();
        $raw = self::clean($rawContent);
        if ($raw === '') {
            throw new ParserException('Порожній файл');
        }

        // rustscan greppable output
        if (preg_match('/^\S+\s*->\s*\[/m', $raw) && !in_array($raw[0], ['{', '['], true)) {
            return $this->parseRustscanGreppable($raw, $result);
        }

        $data = json_decode($raw, true, 512);
        if (json_last_error() !== JSON_ERROR_NONE) {
            // masscan writes a trailing comma before "]" — repair that first.
            $repaired = preg_replace('/,\s*\]\s*$/', ']', $raw) ?? $raw;
            $data = json_decode($repaired, true, 512);
        }

        if (json_last_error() !== JSON_ERROR_NONE) {
            // JSON lines (naabu)
            $records = [];
            $bad = 0;
            foreach (preg_split('/\r?\n/', $raw) ?: [] as $line) {
                $line = trim($line);
                if ($line === '') {
                    continue;
                }
                $rec = json_decode($line, true);
                is_array($rec) ? $records[] = $rec : $bad++;
            }
            if (!$records) {
                throw new ParserException('Файл не є коректним JSON / JSON Lines: ' . json_last_error_msg());
            }
            if ($bad) {
                $result['warnings'][] = "Пропущено некоректних рядків JSONL: {$bad}";
            }
            $data = $records;
        }

        if (!is_array($data)) {
            throw new ParserException('Очікується JSON-об\'єкт або масив');
        }

        // --- 1. nmap XML -> JSON ------------------------------------------------
        $nmaprun = $data['nmaprun'] ?? (isset($data['host']) && (isset($data['@scanner']) || isset($data['scanner'])) ? $data : null);
        if (is_array($nmaprun)) {
            foreach (self::listOf($nmaprun['host'] ?? []) as $host) {
                $this->parseXmlJsonHost($host, $result);
            }
            return $result;
        }

        $list = array_is_list($data) ? $data : [$data];

        // --- 4b. {"ip": [ports]} map ---------------------------------------------
        if (!array_is_list($data) && $this->isIpPortMap($data)) {
            foreach ($data as $ip => $ports) {
                foreach ($ports as $p) {
                    if (($port = self::int($p)) !== null) {
                        $result['services'][] = self::service((string) $ip, $port, guess: true);
                    }
                }
                $result['hosts'][] = ['ip' => (string) $ip, 'hostname' => null, 'os' => null];
            }
            return $result;
        }

        $recognised = 0;
        $hosts = [];
        foreach ($list as $rec) {
            if (!is_array($rec)) {
                continue;
            }
            $ip = self::str($rec['ip'] ?? $rec['host'] ?? $rec['address'] ?? null, 45) ?? '';
            $hostname = isset($rec['host']) && isset($rec['ip']) && $rec['host'] !== $rec['ip'] ? self::str($rec['host']) : null;

            // --- 3. host with a ports array (masscan / rustscan) ----------------
            if (isset($rec['ports']) && is_array($rec['ports'])) {
                foreach ($rec['ports'] as $p) {
                    if (is_array($p)) {
                        $port = self::int($p['port'] ?? $p['portid'] ?? null);
                        if ($port === null) {
                            continue;
                        }
                        $svc = is_array($p['service'] ?? null) ? $p['service'] : [];
                        $result['services'][] = self::service(
                            $ip,
                            $port,
                            (string) ($p['proto'] ?? $p['protocol'] ?? 'tcp'),
                            (string) ($p['status'] ?? $p['state'] ?? 'open'),
                            self::str($svc['name'] ?? $p['service_name'] ?? (is_string($p['service'] ?? null) ? $p['service'] : null)),
                            !isset($svc['banner']),
                            null,
                            null,
                            self::str($svc['banner'] ?? $p['banner'] ?? null, 65_535),
                        );
                        $recognised++;
                    } elseif (($port = self::int($p)) !== null) {
                        $result['services'][] = self::service($ip, $port, guess: true);
                        $recognised++;
                    }
                }
                $hosts[$ip] ??= $hostname;
                continue;
            }

            // --- 2. naabu record -----------------------------------------------
            if (array_key_exists('port', $rec)) {
                $portVal = $rec['port'];
                $proto = $rec['protocol'] ?? 'tcp';
                if (is_array($portVal)) {                       // old naabu
                    $proto = ($portVal['Protocol'] ?? 0) === 1 ? 'udp' : 'tcp';
                    $portVal = $portVal['Port'] ?? null;
                }
                $port = self::int($portVal);
                if ($port === null) {
                    continue;
                }
                $extra = !empty($rec['tls']) || !empty($rec['port']['TLS'] ?? null) ? 'TLS' : null;
                $result['services'][] = self::service($ip, $port, is_string($proto) ? $proto : 'tcp', 'open', null, true, null, null, $extra);
                $hosts[$ip] ??= $hostname;
                $recognised++;
            }
        }

        if ($recognised === 0) {
            throw new ParserException(
                'Невідома JSON-схема. Підтримуються: nmap XML→JSON (jc/xmltodict/xmljson, ключ "nmaprun"), '
                . 'naabu -json, masscan -oJ, rustscan ({"ip": [ports]} або greppable "ip -> [ports]").'
            );
        }
        foreach ($hosts as $ip => $hn) {
            $result['hosts'][] = ['ip' => (string) $ip, 'hostname' => $hn, 'os' => null];
        }
        return $result;
    }

    /** @param array<string, mixed> $result */
    private function parseRustscanGreppable(string $raw, array $result): array
    {
        preg_match_all('/^(\S+)\s*->\s*\[([\d,\s]*)\]/m', $raw, $m, PREG_SET_ORDER);
        foreach ($m as [, $ip, $ports]) {
            foreach (explode(',', $ports) as $p) {
                if (($port = self::int(trim($p))) !== null) {
                    $result['services'][] = self::service($ip, $port, guess: true);
                }
            }
            $result['hosts'][] = ['ip' => $ip, 'hostname' => null, 'os' => null];
        }
        return $result;
    }

    /** @param array<mixed> $data */
    private function isIpPortMap(array $data): bool
    {
        foreach ($data as $k => $v) {
            if (!is_string($k) || filter_var($k, FILTER_VALIDATE_IP) === false || !is_array($v) || !array_is_list($v)) {
                return false;
            }
        }
        return $data !== [];
    }

    // ---------------------------------------------------------------------------
    // xmltodict / badgerfish style helpers
    // ---------------------------------------------------------------------------

    /** Normalise "one element or list of elements" to a list. */
    private static function listOf(mixed $v): array
    {
        if (!is_array($v) || $v === []) {
            return [];
        }
        return array_is_list($v) ? array_values(array_filter($v, 'is_array')) : [$v];
    }

    /** Attribute lookup that copes with "@attr", "attr", "-attr" and badgerfish {"$": value}. */
    private static function attr(mixed $node, string $name): ?string
    {
        if (!is_array($node)) {
            return null;
        }
        foreach (['@' . $name, $name, '-' . $name, '_' . $name] as $k) {
            if (array_key_exists($k, $node)) {
                $v = $node[$k];
                if (is_array($v)) {
                    $v = $v['$'] ?? $v['#text'] ?? $v['$t'] ?? null;
                }
                return $v === null || is_array($v) ? null : (string) $v;
            }
        }
        return null;
    }

    /** @param array<string, mixed> $result */
    private function parseXmlJsonHost(array $host, array &$result): void
    {
        $status = $host['status'] ?? null;
        if ($status !== null && ($st = self::attr($status, 'state')) !== null && $st !== 'up') {
            return;
        }

        $ip = '';
        foreach (self::listOf($host['address'] ?? []) as $addr) {
            $type = self::attr($addr, 'addrtype');
            if ($type === 'ipv4' || ($type === 'ipv6' && $ip === '')) {
                $ip = (string) self::attr($addr, 'addr');
            }
        }

        $hostname = null;
        $hostnames = $host['hostnames'] ?? null;
        if (is_array($hostnames)) {
            foreach (self::listOf($hostnames['hostname'] ?? []) as $hn) {
                $hostname ??= self::str(self::attr($hn, 'name'));
            }
        }

        $os = null;
        $best = -1;
        if (is_array($host['os'] ?? null)) {
            foreach (self::listOf($host['os']['osmatch'] ?? []) as $om) {
                $acc = (int) self::attr($om, 'accuracy');
                if ($acc > $best) {
                    $best = $acc;
                    $os = self::str(self::attr($om, 'name'), 120);
                }
            }
        }

        $ports = is_array($host['ports'] ?? null) ? self::listOf($host['ports']['port'] ?? []) : [];
        foreach ($ports as $p) {
            $port = self::int(self::attr($p, 'portid'));
            if ($port === null) {
                continue;
            }
            $svc = $p['service'] ?? [];
            $name = self::attr($svc, 'name');
            if (($tunnel = self::attr($svc, 'tunnel')) && $name) {
                $name = "{$tunnel}/{$name}";
            }
            $extra = implode('; ', array_filter([
                self::attr($svc, 'extrainfo'),
                ($ost = self::attr($svc, 'ostype')) ? "OS: {$ost}" : null,
            ]));
            if ($os === null && $ost) {
                $os = self::str($ost, 120);
            }

            $result['services'][] = self::service(
                $ip,
                $port,
                self::attr($p, 'protocol') ?? 'tcp',
                self::attr($p['state'] ?? [], 'state') ?? 'unknown',
                $name,
                self::attr($svc, 'method') !== 'probed',
                self::attr($svc, 'product'),
                self::attr($svc, 'version'),
                $extra,
                $this->xmlJsonScripts($p['script'] ?? []),
            );
        }

        $hostScripts = [];
        foreach (self::listOf($host['hostscript'] ?? []) as $hs) {
            $hostScripts = [...$hostScripts, ...$this->xmlJsonScripts($hs['script'] ?? [])];
        }
        if ($hostScripts) {
            $result['services'][] = self::service($ip, 0, 'host', 'info', 'host-scripts', false, null, null, 'Host-level NSE scripts', $hostScripts);
        }

        $result['hosts'][] = ['ip' => $ip, 'hostname' => $hostname, 'os' => $os];
    }

    /** @return list<array{id: string, output: string}> */
    private function xmlJsonScripts(mixed $scripts): array
    {
        $out = [];
        foreach (self::listOf($scripts) as $s) {
            $id = self::attr($s, 'id');
            if ($id === null || $id === '') {
                continue;
            }
            $out[] = ['id' => $id, 'output' => mb_substr(trim((string) self::attr($s, 'output'), "\n"), 0, 60_000)];
        }
        return $out;
    }
}
