<?php

declare(strict_types=1);

namespace App\Parsers;

use RuntimeException;

/** Raised when a scan file cannot be parsed; mapped to HTTP 422. */
final class ParserException extends RuntimeException
{
}
