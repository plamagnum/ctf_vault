<?php

declare(strict_types=1);

namespace App;

/**
 * Declarative input validation for JSON bodies.
 *
 * Schema per field:
 *   type     string|text|int|bool|enum|url|tags|datetime
 *   max      max length (strings) / max value (int)
 *   min      min value (int)
 *   values   allowed values (enum)
 *   required true -> must be present & non-empty on create
 *   default  value used on create when absent
 */
final class Validator
{
    /**
     * @param array<string, mixed> $input
     * @param array<string, array<string, mixed>> $schema
     * @return array<string, mixed> cleaned values (only known fields)
     */
    public static function validate(array $input, array $schema, bool $partial = false): array
    {
        $out = [];
        $errors = [];

        foreach ($schema as $field => $rule) {
            $present = array_key_exists($field, $input);
            if (!$present) {
                if ($partial) {
                    continue;
                }
                if (!empty($rule['required'])) {
                    $errors[$field] = 'Обов\'язкове поле';
                    continue;
                }
                if (array_key_exists('default', $rule)) {
                    $out[$field] = $rule['default'];
                }
                continue;
            }

            try {
                $value = self::cast($input[$field], $rule);
            } catch (\InvalidArgumentException $e) {
                $errors[$field] = $e->getMessage();
                continue;
            }
            if ($value === null && !empty($rule['required'])) {
                $errors[$field] = 'Поле не може бути порожнім';
                continue;
            }
            $out[$field] = $value;
        }

        if ($errors) {
            throw HttpException::unprocessable('Помилка валідації', $errors);
        }
        if ($partial && $out === []) {
            throw HttpException::unprocessable('Немає полів для оновлення');
        }
        return $out;
    }

    /** @param array<string, mixed> $rule */
    private static function cast(mixed $v, array $rule): mixed
    {
        $type = $rule['type'] ?? 'string';

        if ($v === null || (is_string($v) && trim($v) === '' && $type !== 'bool')) {
            return null;
        }

        switch ($type) {
            case 'string':
            case 'text':
                if (!is_scalar($v)) {
                    throw new \InvalidArgumentException('Очікується рядок');
                }
                $s = (string) $v;
                if ($type === 'string') {
                    $s = trim($s);
                }
                if (!mb_check_encoding($s, 'UTF-8')) {
                    throw new \InvalidArgumentException('Некоректне кодування UTF-8');
                }
                $max = $rule['max'] ?? ($type === 'string' ? 255 : 16_000_000);
                if (mb_strlen($s) > $max) {
                    throw new \InvalidArgumentException("Максимум {$max} символів");
                }
                return $s;

            case 'int':
                if (is_bool($v) || !(is_int($v) || (is_string($v) && preg_match('/^-?\d+$/', trim($v))))) {
                    throw new \InvalidArgumentException('Очікується ціле число');
                }
                $i = (int) $v;
                if (isset($rule['min']) && $i < $rule['min']) {
                    throw new \InvalidArgumentException("Мінімум {$rule['min']}");
                }
                if (isset($rule['max']) && $i > $rule['max']) {
                    throw new \InvalidArgumentException("Максимум {$rule['max']}");
                }
                return $i;

            case 'bool':
                if (is_bool($v)) {
                    return $v ? 1 : 0;
                }
                if ($v === 1 || $v === 0 || in_array($v, ['1', '0', 'true', 'false', 'on', 'off', ''], true)) {
                    return in_array($v, [1, '1', 'true', 'on'], true) ? 1 : 0;
                }
                throw new \InvalidArgumentException('Очікується boolean');

            case 'enum':
                $values = $rule['values'] ?? [];
                foreach ($values as $allowed) {
                    // case-insensitive match, but store canonical spelling
                    if (is_string($v) && strcasecmp($allowed, trim($v)) === 0) {
                        return $allowed;
                    }
                }
                throw new \InvalidArgumentException('Допустимі значення: ' . implode(', ', $values));

            case 'url':
                if (!is_string($v)) {
                    throw new \InvalidArgumentException('Очікується URL');
                }
                $u = trim($v);
                if (mb_strlen($u) > ($rule['max'] ?? 1024)) {
                    throw new \InvalidArgumentException('URL задовгий');
                }
                $scheme = strtolower((string) parse_url($u, PHP_URL_SCHEME));
                if (!in_array($scheme, ['http', 'https'], true) || filter_var($u, FILTER_VALIDATE_URL) === false) {
                    throw new \InvalidArgumentException('Дозволені лише http(s) URL');
                }
                return $u;

            case 'tags':
                $list = is_array($v) ? $v : explode(',', (string) $v);
                $tags = [];
                foreach ($list as $t) {
                    if (!is_scalar($t)) {
                        continue;
                    }
                    $t = mb_strtolower(trim((string) $t));
                    $t = preg_replace('/[^\p{L}\p{N}._+#\/-]+/u', '-', $t) ?? '';
                    $t = trim($t, '-');
                    if ($t !== '' && !in_array($t, $tags, true)) {
                        $tags[] = $t;
                    }
                }
                $joined = implode(',', $tags);
                if (mb_strlen($joined) > 255) {
                    throw new \InvalidArgumentException('Забагато тегів (максимум 255 символів)');
                }
                return $joined === '' ? null : $joined;

            case 'datetime':
                if (!is_string($v)) {
                    throw new \InvalidArgumentException('Очікується дата');
                }
                $ts = strtotime($v);
                if ($ts === false) {
                    throw new \InvalidArgumentException('Некоректна дата');
                }
                return gmdate('Y-m-d H:i:s', $ts);
        }

        throw new \LogicException("Unknown rule type {$type}");
    }
}
