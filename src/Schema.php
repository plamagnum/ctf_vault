<?php

declare(strict_types=1);

namespace App;

/**
 * Domain constants and validation schemas shared by controllers.
 */
final class Schema
{
    public const PLATFORMS   = ['HTB', 'THM', 'CTFtime', 'Custom'];
    public const CATEGORIES  = ['Boot2Root', 'Web', 'Pwn', 'Rev', 'Crypto', 'AD', 'Forensics', 'OSINT', 'Misc'];
    public const STATUSES    = ['in_progress', 'pwned', 'archived'];
    public const STAGES      = ['recon', 'initial_access', 'privesc', 'lateral_movement', 'post_exploit'];
    public const SECRET_TYPES = ['password', 'hash', 'key', 'token'];
    public const LINK_TYPES  = ['writeup', 'exploit', 'cve', 'docs', 'tool', 'cheatsheet'];
    public const FLAG_TYPES  = ['user', 'root', 'web', 'custom'];

    /** @return array<string, array<string, mixed>> */
    public static function target(): array
    {
        return [
            'name'       => ['type' => 'string', 'max' => 120, 'required' => true],
            'platform'   => ['type' => 'enum', 'values' => self::PLATFORMS, 'default' => 'Custom'],
            'ip_or_url'  => ['type' => 'string', 'max' => 255],
            'os'         => ['type' => 'string', 'max' => 120],
            'difficulty' => ['type' => 'string', 'max' => 20],
            'category'   => ['type' => 'enum', 'values' => self::CATEGORIES],
            'status'     => ['type' => 'enum', 'values' => self::STATUSES, 'default' => 'in_progress'],
            'notes'      => ['type' => 'text', 'max' => 16_000_000],
        ];
    }

    /** @return array<string, array<string, mixed>> */
    public static function attack(): array
    {
        return [
            'stage'          => ['type' => 'enum', 'values' => self::STAGES, 'default' => 'recon'],
            'attack_type'    => ['type' => 'string', 'max' => 100, 'required' => true],
            'cve'            => ['type' => 'string', 'max' => 32],
            'description'    => ['type' => 'text', 'max' => 65_535],
            'payload_or_cmd' => ['type' => 'text', 'max' => 65_535],
            'success'        => ['type' => 'bool', 'default' => 0],
        ];
    }

    /** @return array<string, array<string, mixed>> */
    public static function credential(): array
    {
        return [
            'username'    => ['type' => 'string', 'max' => 255],
            'secret'      => ['type' => 'text', 'max' => 65_535, 'required' => true],
            'secret_type' => ['type' => 'enum', 'values' => self::SECRET_TYPES, 'default' => 'password'],
            'service'     => ['type' => 'string', 'max' => 100],
            'source'      => ['type' => 'string', 'max' => 255],
            'valid'       => ['type' => 'bool', 'default' => 1],
        ];
    }

    /** @return array<string, array<string, mixed>> */
    public static function flag(): array
    {
        return [
            'flag_type'   => ['type' => 'enum', 'values' => self::FLAG_TYPES, 'default' => 'user'],
            'value'       => ['type' => 'string', 'max' => 255, 'required' => true],
            'captured_at' => ['type' => 'datetime'],
        ];
    }

    /** @return array<string, array<string, mixed>> */
    public static function link(): array
    {
        return [
            'url'       => ['type' => 'url', 'max' => 1024, 'required' => true],
            'title'     => ['type' => 'string', 'max' => 255],
            'link_type' => ['type' => 'enum', 'values' => self::LINK_TYPES, 'default' => 'docs'],
            'tags'      => ['type' => 'tags'],
            'notes'     => ['type' => 'text', 'max' => 65_535],
        ];
    }
}
