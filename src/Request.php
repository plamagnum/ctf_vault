<?php

declare(strict_types=1);

namespace App;

/**
 * Thin immutable wrapper around the current HTTP request.
 */
final class Request
{
    /** @var array<string, mixed>|null */
    private ?array $jsonCache = null;

    /**
     * @param array<string, mixed> $query
     * @param array<string, string> $headers lower-cased header names
     * @param array<string, mixed> $post
     * @param array<string, mixed> $files
     */
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public readonly array $query,
        public readonly array $headers,
        private readonly string $rawBody,
        public readonly array $post = [],
        public readonly array $files = [],
    ) {
    }

    public static function fromGlobals(): self
    {
        $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $uri = $_SERVER['REQUEST_URI'] ?? '/';
        $path = rawurldecode((string) (parse_url($uri, PHP_URL_PATH) ?? '/'));
        $path = '/' . trim($path, '/');

        $headers = [];
        foreach ($_SERVER as $key => $value) {
            if (str_starts_with($key, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr($key, 5)))] = (string) $value;
            }
        }
        if (isset($_SERVER['CONTENT_TYPE'])) {
            $headers['content-type'] = (string) $_SERVER['CONTENT_TYPE'];
        }

        // multipart bodies are already consumed into $_POST/$_FILES by PHP.
        $isMultipart = str_starts_with(strtolower($headers['content-type'] ?? ''), 'multipart/form-data');
        $raw = $isMultipart ? '' : (string) file_get_contents('php://input');

        return new self($method, $path, $_GET, $headers, $raw, $_POST, $_FILES);
    }

    public function header(string $name): ?string
    {
        return $this->headers[strtolower($name)] ?? null;
    }

    public function queryString(string $key, ?string $default = null): ?string
    {
        $v = $this->query[$key] ?? null;
        if (!is_string($v)) {
            return $default;
        }
        $v = trim($v);
        return $v === '' ? $default : $v;
    }

    /**
     * Decoded JSON body (object). Throws 400 on malformed JSON.
     *
     * @return array<string, mixed>
     */
    public function json(): array
    {
        if ($this->jsonCache !== null) {
            return $this->jsonCache;
        }
        if (trim($this->rawBody) === '') {
            return $this->jsonCache = [];
        }
        try {
            $data = json_decode($this->rawBody, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw HttpException::badRequest('Malformed JSON body: ' . $e->getMessage());
        }
        if (!is_array($data) || array_is_list($data) && $data !== []) {
            throw HttpException::badRequest('JSON body must be an object');
        }
        return $this->jsonCache = $data;
    }
}
