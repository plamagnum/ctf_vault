<?php

declare(strict_types=1);

namespace App;

use RuntimeException;

/**
 * Exception that maps directly onto an HTTP error response.
 */
final class HttpException extends RuntimeException
{
    /** @param array<string, mixed> $details */
    public function __construct(
        public readonly int $status,
        string $message,
        public readonly array $details = [],
    ) {
        parent::__construct($message, $status);
    }

    public static function badRequest(string $message): self
    {
        return new self(400, $message);
    }

    public static function notFound(string $message = 'Not found'): self
    {
        return new self(404, $message);
    }

    /** @param array<string, string> $fields */
    public static function unprocessable(string $message, array $fields = []): self
    {
        return new self(422, $message, $fields ? ['fields' => $fields] : []);
    }
}
