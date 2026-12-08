<?php

declare(strict_types=1);

namespace App\Parsers;

use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * nmap -oX output.
 *
 * Handles interrupted scans (Ctrl+C leaves the XML without closing tags) by
 * salvaging every complete <host>...</host> element.
 */
final class NmapXmlParser extends AbstractParser
{
    public function name(): string
    {
        return 'nmap_xml';
    }

    public function parse(string $rawContent): array
    {
        $result = $this->emptyResult();
        $xml = self::clean($rawContent);
        if ($xml === '') {
            throw new ParserException('Порожній файл');
        }

        // Remove the DOCTYPE (and any internal subset with entity declarations): nmap's is
        // just "<!DOCTYPE nmaprun>", and dropping it rules out entity-expansion tricks.
        $xml = preg_replace('/<!DOCTYPE\s[^>\[]*(\[.*?\])?\s*>/is', '', $xml, 1) ?? $xml;
        // The XSL stylesheet PI is irrelevant.
        $xml = preg_replace('/<\?xml-stylesheet[^>]*\?>/i', '', $xml) ?? $xml;

        $dom = $this->load($xml, $errors);
        if ($dom === null || $errors) {
            $recovered = $this->recover($xml);
            if ($recovered === null) {
                $first = $errors[0] ?? 'невідома помилка';
                throw new ParserException(
                    'Некоректний Nmap XML і не вдалося відновити жодного завершеного <host>: ' . $first
                );
            }
            [$dom, $count] = $recovered;
            $result['warnings'][] = "XML пошкоджено або скан перервано — відновлено завершених хостів: {$count}";
        }

        $root = $dom->documentElement;
        if ($root === null || $root->nodeName !== 'nmaprun') {
            throw new ParserException('Це не Nmap XML: кореневий елемент має бути <nmaprun>');
        }

        $xp = new DOMXPath($dom);
        foreach ($xp->query('/nmaprun/host') ?: [] as $hostEl) {
            /** @var DOMElement $hostEl */
            $this->parseHost($xp, $hostEl, $result);
        }

        if ($result['hosts'] === [] && $result['services'] === []) {
            $result['warnings'][] = 'У файлі немає активних хостів (status=up)';
        }
        return $result;
    }

    /**
     * @param list<string> $errors
     */
    private function load(string $xml, ?array &$errors): ?DOMDocument
    {
        $errors = [];
        $prev = libxml_use_internal_errors(true);
        libxml_clear_errors();
        $dom = new DOMDocument();
        $ok = $dom->loadXML($xml, LIBXML_NONET | LIBXML_COMPACT);
        foreach (libxml_get_errors() as $err) {
            if ($err->level >= LIBXML_ERR_ERROR) {
                $errors[] = sprintf('рядок %d: %s', $err->line, trim($err->message));
            }
        }
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        return $ok ? $dom : null;
    }

    /**
     * Extract complete <host> elements from broken XML and re-wrap them.
     *
     * @return array{0: DOMDocument, 1: int}|null
     */
    private function recover(string $xml): ?array
    {
        if (!preg_match_all('#<host[\s>].*?</host>#s', $xml, $m) || !$m[0]) {
            return null;
        }
        $good = [];
        foreach ($m[0] as $chunk) {
            // validate each host on its own so one corrupt host does not sink the rest
            if ($this->load('<nmaprun>' . $chunk . '</nmaprun>', $errs) !== null && !$errs) {
                $good[] = $chunk;
            }
        }
        if (!$good) {
            return null;
        }
        $dom = $this->load('<nmaprun>' . implode("\n", $good) . '</nmaprun>', $errs);
        return $dom ? [$dom, count($good)] : null;
    }

    /** @param array<string, mixed> $result */
    private function parseHost(DOMXPath $xp, DOMElement $host, array &$result): void
    {
        $status = $xp->query('status', $host)->item(0);
        if ($status instanceof DOMElement && $status->getAttribute('state') !== '' && $status->getAttribute('state') !== 'up') {
            return;
        }

        $ip = '';
        foreach ($xp->query('address', $host) ?: [] as $addr) {
            /** @var DOMElement $addr */
            $type = $addr->getAttribute('addrtype');
            if ($type === 'ipv4' || ($type === 'ipv6' && $ip === '')) {
                $ip = $addr->getAttribute('addr');
            }
        }

        $hostname = null;
        foreach ($xp->query('hostnames/hostname', $host) ?: [] as $hn) {
            /** @var DOMElement $hn */
            $hostname ??= self::str($hn->getAttribute('name'));
            if ($hn->getAttribute('type') === 'user') {
                $hostname = self::str($hn->getAttribute('name'));
                break;
            }
        }

        // OS: best osmatch, otherwise the "ostype" reported by service detection.
        $os = null;
        $bestAccuracy = -1;
        foreach ($xp->query('os/osmatch', $host) ?: [] as $om) {
            /** @var DOMElement $om */
            $acc = (int) $om->getAttribute('accuracy');
            if ($acc > $bestAccuracy) {
                $bestAccuracy = $acc;
                $os = self::str($om->getAttribute('name'), 120);
                if ($os !== null && $acc > 0 && $acc < 100) {
                    $os = mb_substr("{$os} ({$acc}%)", 0, 120);
                }
            }
        }

        foreach ($xp->query('ports/port', $host) ?: [] as $portEl) {
            /** @var DOMElement $portEl */
            $port = self::int($portEl->getAttribute('portid'));
            if ($port === null) {
                continue;
            }
            $stateEl = $xp->query('state', $portEl)->item(0);
            $svcEl = $xp->query('service', $portEl)->item(0);

            $name = $product = $version = $extra = null;
            $guess = true;
            if ($svcEl instanceof DOMElement) {
                $name = $svcEl->getAttribute('name');
                $tunnel = $svcEl->getAttribute('tunnel');
                if ($tunnel !== '' && $name !== '') {
                    $name = "{$tunnel}/{$name}";
                }
                $guess = $svcEl->getAttribute('method') !== 'probed';
                $product = $svcEl->getAttribute('product');
                $version = $svcEl->getAttribute('version');
                $extraParts = array_filter([
                    $svcEl->getAttribute('extrainfo'),
                    $svcEl->getAttribute('hostname') !== '' ? 'Host: ' . $svcEl->getAttribute('hostname') : '',
                    $svcEl->getAttribute('ostype') !== '' ? 'OS: ' . $svcEl->getAttribute('ostype') : '',
                ]);
                $cpes = [];
                foreach ($xp->query('cpe', $svcEl) ?: [] as $cpe) {
                    $cpes[] = trim($cpe->textContent);
                }
                if ($cpes) {
                    $extraParts[] = implode(' ', $cpes);
                }
                $extra = implode('; ', $extraParts);
                if ($os === null && $svcEl->getAttribute('ostype') !== '') {
                    $os = self::str($svcEl->getAttribute('ostype'), 120);
                }
            }

            $result['services'][] = self::service(
                $ip,
                $port,
                $portEl->getAttribute('protocol') ?: 'tcp',
                $stateEl instanceof DOMElement ? ($stateEl->getAttribute('state') ?: 'unknown') : 'unknown',
                $name,
                $guess,
                $product,
                $version,
                $extra,
                $this->scripts($xp, $portEl),
            );
        }

        // Host-level NSE scripts (smb-os-discovery, ...) are kept as a pseudo-service.
        $hostScripts = [];
        foreach ($xp->query('hostscript', $host) ?: [] as $hs) {
            /** @var DOMElement $hs */
            $hostScripts = [...$hostScripts, ...$this->scripts($xp, $hs)];
        }
        if ($hostScripts) {
            $result['services'][] = self::service($ip, 0, 'host', 'info', 'host-scripts', false, null, null, 'Host-level NSE scripts', $hostScripts);
        }

        if ($ip !== '' || $hostname !== null) {
            $result['hosts'][] = ['ip' => $ip, 'hostname' => $hostname, 'os' => $os];
        }
    }

    /** @return list<array{id: string, output: string}> */
    private function scripts(DOMXPath $xp, DOMElement $parent): array
    {
        $out = [];
        foreach ($xp->query('script', $parent) ?: [] as $s) {
            /** @var DOMElement $s */
            $id = $s->getAttribute('id');
            if ($id === '') {
                continue;
            }
            $output = $s->getAttribute('output');
            if ($output === '') {
                $output = trim($s->textContent);
            }
            $out[] = ['id' => $id, 'output' => mb_substr(trim($output, "\n"), 0, 60_000)];
        }
        return $out;
    }
}
