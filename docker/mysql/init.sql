-- ctf-vault-web schema. Executed once by the MySQL entrypoint on an empty data volume.
SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci;
SET time_zone = '+00:00';
-- Tables are created in MYSQL_DATABASE (the entrypoint selects it before running this file).


-- ---------------------------------------------------------------------------
-- Targets (machines / challenges)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS targets (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    name        VARCHAR(120)    NOT NULL,
    platform    ENUM('HTB','THM','CTFtime','Custom') NOT NULL DEFAULT 'Custom',
    ip_or_url   VARCHAR(255)    NULL,
    os          VARCHAR(120)    NULL,
    difficulty  VARCHAR(20)     NULL,
    category    VARCHAR(32)     NULL COMMENT 'Boot2Root, Web, Pwn, Rev, Crypto, AD, ...',
    status      ENUM('in_progress','pwned','archived') NOT NULL DEFAULT 'in_progress',
    notes       MEDIUMTEXT      NULL,
    created_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_targets_name (name),
    KEY idx_targets_status (status),
    KEY idx_targets_platform (platform),
    FULLTEXT KEY ft_targets (name, os, notes)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Ports / services (nmap, naabu, masscan, rustscan ...)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS services (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    target_id     BIGINT UNSIGNED NOT NULL,
    ip            VARCHAR(45)     NOT NULL DEFAULT '',
    port          INT UNSIGNED    NOT NULL,
    protocol      VARCHAR(10)     NOT NULL DEFAULT 'tcp',
    state         VARCHAR(20)     NOT NULL DEFAULT 'open',
    service_name  VARCHAR(100)    NULL,
    product       VARCHAR(255)    NULL,
    version       VARCHAR(255)    NULL,
    extra_info    TEXT            NULL,
    nse_scripts   JSON            NULL COMMENT '[{"id": "...", "output": "..."}]',
    created_at    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_target_port (target_id, ip, port, protocol),
    KEY idx_services_port (port),
    FULLTEXT KEY ft_services (service_name, product, version, extra_info),
    CONSTRAINT fk_services_target FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Attacks, vulnerabilities, payloads
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS attacks (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    target_id       BIGINT UNSIGNED NOT NULL,
    stage           ENUM('recon','initial_access','privesc','lateral_movement','post_exploit') NOT NULL DEFAULT 'recon',
    attack_type     VARCHAR(100)    NOT NULL,
    cve             VARCHAR(32)     NULL,
    description     TEXT            NULL,
    payload_or_cmd  TEXT            NULL,
    success         TINYINT(1)      NOT NULL DEFAULT 0,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_attacks_target_stage (target_id, stage),
    KEY idx_attacks_cve (cve),
    FULLTEXT KEY ft_attacks (attack_type, cve, description, payload_or_cmd),
    CONSTRAINT fk_attacks_target FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Credentials and hashes
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS credentials (
    id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    target_id    BIGINT UNSIGNED NOT NULL,
    username     VARCHAR(255)    NULL,
    secret       TEXT            NULL,
    secret_type  ENUM('password','hash','key','token') NOT NULL DEFAULT 'password',
    service      VARCHAR(100)    NULL,
    source       VARCHAR(255)    NULL,
    valid        TINYINT(1)      NOT NULL DEFAULT 1,
    created_at   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_credentials_target (target_id),
    CONSTRAINT fk_credentials_target FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Links: target_id NULL = global bookmark / cheatsheet
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS links (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    target_id   BIGINT UNSIGNED NULL,
    url         VARCHAR(1024)   NOT NULL,
    title       VARCHAR(255)    NULL,
    link_type   ENUM('writeup','exploit','cve','docs','tool','cheatsheet') NOT NULL DEFAULT 'docs',
    tags        VARCHAR(255)    NULL COMMENT 'comma separated, lower-case',
    notes       TEXT            NULL,
    created_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_links_target (target_id),
    FULLTEXT KEY ft_links (title, tags, notes, url),
    CONSTRAINT fk_links_target FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Flags
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS flags (
    id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    target_id    BIGINT UNSIGNED NOT NULL,
    flag_type    ENUM('user','root','web','custom') NOT NULL DEFAULT 'user',
    value        VARCHAR(255)    NOT NULL,
    captured_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_flags_target (target_id),
    CONSTRAINT fk_flags_target FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Web paths (ffuf / nuclei)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS web_paths (
    id                BIGINT UNSIGNED   NOT NULL AUTO_INCREMENT,
    target_id         BIGINT UNSIGNED   NOT NULL,
    url               VARCHAR(1024)     NOT NULL,
    status_code       SMALLINT UNSIGNED NULL,
    content_length    INT UNSIGNED      NULL,
    tool              VARCHAR(32)       NOT NULL,
    template_or_info  TEXT              NULL,
    created_at        DATETIME          NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at        DATETIME          NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_target_url_tool (target_id, tool, url(255)),
    KEY idx_web_paths_status (target_id, status_code),
    CONSTRAINT fk_web_paths_target FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Import history
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scan_imports (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    target_id       BIGINT UNSIGNED NOT NULL,
    filename        VARCHAR(255)    NOT NULL,
    parser_type     VARCHAR(32)     NOT NULL,
    items_imported  INT UNSIGNED    NOT NULL DEFAULT 0,
    imported_at     DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_scan_imports_target (target_id),
    CONSTRAINT fk_scan_imports_target FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- A few global bookmarks to start with
-- ---------------------------------------------------------------------------
INSERT INTO links (target_id, url, title, link_type, tags, notes) VALUES
 (NULL, 'https://gtfobins.github.io/', 'GTFOBins', 'cheatsheet', 'linux,privesc,suid,sudo', 'Unix binaries that can be abused to bypass local restrictions.'),
 (NULL, 'https://lolbas-project.github.io/', 'LOLBAS', 'cheatsheet', 'windows,privesc,lolbin', 'Living Off The Land Binaries, Scripts and Libraries.'),
 (NULL, 'https://book.hacktricks.wiki/', 'HackTricks', 'docs', 'methodology,pentest,web,ad', 'General pentest methodology.'),
 (NULL, 'https://github.com/swisskyrepo/PayloadsAllTheThings', 'PayloadsAllTheThings', 'cheatsheet', 'payloads,web,sqli,lfi,ssti', 'Payload lists for most web vulnerability classes.'),
 (NULL, 'https://www.revshells.com/', 'Reverse Shell Generator', 'tool', 'shell,reverse-shell', 'Generates reverse shell one-liners.');
