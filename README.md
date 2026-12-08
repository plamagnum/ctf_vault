# ctf-vault-web

Локальний self-hosted веб-додаток для обліку та аналізу CTF (HTB, THM, CTFtime, локальні лабораторії):
цілі, порти/сервіси, вектори атак і payload-и, credentials, прапори, глобальна база посилань,
імпорт звітів сканерів (Drag & Drop), повнотекстовий пошук і експорт write-up-ів у Markdown.

Стек: Docker Compose (`nginx:alpine` + `php:8.3-fpm-alpine` + `mysql:8.0`), чистий PHP 8.3 без
фреймворків і Composer, Vanilla JS (ES Modules) без збірників.

## Швидкий старт

```bash
cp .env.example .env        # за бажанням змініть паролі БД
docker compose up -d --build
```

Відкрийте <http://127.0.0.1:8080>. Порт прокинуто лише на `127.0.0.1`.

Перевірка API: `curl http://127.0.0.1:8080/api/health`.

Скинути базу повністю (схема `init.sql` застосовується лише на порожньому volume):

```bash
docker compose down -v
```

## Конфігурація (`.env`)

| Змінна | За замовчуванням | Опис |
|---|---|---|
| `BIND_ADDR` / `HTTP_PORT` | `127.0.0.1` / `8080` | Де слухає nginx на хості |
| `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_ROOT_PASSWORD` | див. `.env.example` | Облікові дані MySQL (застосовуються при першому старті) |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Дозволені значення заголовка `Host` (захист від DNS-rebinding). Додайте IP/ім'я, якщо відкриваєте доступ у LAN |
| `APP_DEBUG` | `0` | `1` — показувати текст винятку у відповідях 500 |

Код `src/` і `public/` змонтовано в контейнери read-only, тож зміни PHP/JS застосовуються без перезбірки.

## Імпорт сканів

Перетягніть файл у зону «Імпорт сканів» на сторінці цілі (або `POST /api/targets/{id}/import`).
Формат визначається автоматично; парсер можна обрати вручну.

| Парсер | Команда | Що імпортується |
|---|---|---|
| `nmap_xml` | `nmap -sC -sV -oX scan.xml <ip>` | IP, hostname, ОС (`osmatch`), порти, стан, `service` (name/product/version/extrainfo/CPE), NSE-скрипти портів і хоста |
| `nmap_json` | `jc --xml` / xmltodict / xmljson від nmap XML; `naabu -json`; `masscan -oJ`; rustscan (`{"ip":[ports]}` або greppable `ip -> [ports]`) | Порти та сервіси |
| `ffuf` | `ffuf ... -of json -o ffuf.json` | `url`, `status`, `length`, `words`, `lines`, `redirectlocation` → Web-шляхи |
| `nuclei` | `nuclei ... -jsonl -o nuclei.jsonl` | Кожна знахідка → Web-шляхи; `medium`/`high`/`critical` → також «Атаки» (без дублікатів) |

Особливості:

- **Ідемпотентність.** `services` і `web_paths` пишуться через `INSERT ... ON DUPLICATE KEY UPDATE`
  (ключі `uq_target_port`, `uq_target_url_tool`). Детальний скан `-sV -sC` доповнює швидкий `-p-`;
  назва сервісу, вгадана nmap за таблицею портів, не перезаписує визначену probe-ами; NSE-вивід
  об'єднується за id скрипта. Відповідь містить лічильники `inserted / updated / unchanged`.
- **Перерваний nmap (Ctrl+C).** Якщо XML обірваний, витягуються всі завершені `<host>`; якщо таких
  немає — повертається `422` з описом помилки.
- Кілька шаблонів nuclei на одному URL дописуються в поле інформації, а не перезаписують одне одного.
- Порожні IP / ОС цілі заповнюються з даних скану.
- Ліміт файлу — 50 МБ (nginx `client_max_body_size`, PHP `upload_max_filesize`/`post_max_size`).

Приклади файлів для перевірки лежать у `samples/`.

## REST API

Усі відповіді — `application/json` (крім експорту). Помилки: `{"error": "...", "fields": {...}}`
з кодами `400`, `403`, `404`, `405`, `413`, `422`, `500`.

Змінюючі запити (`POST`/`PATCH`/`DELETE`) мають містити заголовок `X-Requested-With: ctf-vault`
(захист від CSRF: браузер не надішле його cross-origin без CORS preflight, який сервер не схвалює).

| Метод | Шлях | Опис |
|---|---|---|
| GET | `/api/targets?status=&platform=&category=` | Список цілей з лічильниками (`ports_count`, `attacks_count`, `flags_count`, `creds_count`) |
| POST | `/api/targets` | Створити ціль |
| GET | `/api/targets/{id}` | Повна картка: services, attacks, credentials, flags, links, web_paths, imports |
| PATCH | `/api/targets/{id}` | Оновити поля (статус, IP, ОС, нотатки …) |
| DELETE | `/api/targets/{id}` | Видалити (каскадно) |
| POST | `/api/targets/{id}/attacks` · PATCH/DELETE `/api/attacks/{itemId}` | Атаки |
| POST | `/api/targets/{id}/credentials` · PATCH/DELETE `/api/credentials/{itemId}` | Облікові дані |
| POST | `/api/targets/{id}/flags` · PATCH/DELETE `/api/flags/{itemId}` | Прапори |
| POST | `/api/targets/{id}/links` · PATCH/DELETE `/api/links/{itemId}` | Посилання цілі |
| DELETE | `/api/services/{itemId}`, `/api/web_paths/{itemId}` | Видалити порт / web-шлях |
| GET | `/api/links?global=1&tag=&type=&target_id=` | База посилань + хмара тегів |
| POST | `/api/links` | Глобальне посилання (або з `target_id`) |
| POST | `/api/targets/{id}/import` | `multipart/form-data`: `file`, `parser=auto\|nmap_xml\|nmap_json\|ffuf\|nuclei` |
| GET | `/api/search?q=&scope=all\|targets\|services\|attacks\|links\|creds` | Глобальний пошук |
| GET | `/api/targets/{id}/export?format=md&redact=0\|1` | Markdown write-up (`Content-Disposition: attachment`) |
| GET | `/api/health` | Перевірка стану |

Приклад:

```bash
curl -s -X POST http://127.0.0.1:8080/api/targets \
  -H 'X-Requested-With: ctf-vault' -H 'Content-Type: application/json' \
  -d '{"name":"Vault","platform":"HTB","category":"Web"}'

curl -s -X POST http://127.0.0.1:8080/api/targets/1/import \
  -H 'X-Requested-With: ctf-vault' -F file=@scan.xml -F parser=auto
```

### Пошук

- `MATCH ... AGAINST` у boolean mode, кожне слово обов'язкове, з префіксним збігом (`apach` → Apache).
  Токени з розділовими знаками (`CVE-2021-41773`, `10.10.11.42`, `etc/passwd`) шукаються як фрази.
- MySQL запущено з `innodb_ft_min_token_size=2` і вимкненими stopwords.
- Fallback на `LIKE`: для запитів коротших за 3 символи, числових (`80` — також точний збіг за портом)
  або коли FULLTEXT нічого не знайшов. Короткі слова (`AD`, `LFI`) у fallback шукаються як цілі слова,
  щоб `AD` не знаходило `admin`.
- Значення секретів (паролі/хеші) навмисно не індексуються пошуком; credentials шукаються за
  користувачем, сервісом і джерелом.

### Експорт

`redact=1` маскує паролі, хеші, ключі й прапори (`HTB{********}`) — не лише в таблицях, а й там, де ці
значення були вставлені в нотатки, payload-и чи вивід NSE.

## Веб-інтерфейс

- `/` — фокус на глобальному пошуку (стрілки ↑/↓ та Enter для навігації по результатах).
- Сайдбар: фільтри статусу/платформи/категорії, список цілей з лічильниками, «База знань».
- Вкладки цілі: **Огляд** (метадані, прапори з прихованими значеннями, нотатки з Ctrl+S, історія імпорту),
  **Порти** (сортування за колонками, «лише open», розкриття NSE), **Атаки** (групування за етапами,
  бейджі CVE з посиланням на NVD, підсвітка успішних, копіювання команд), **Credentials** (маскування,
  копіювання), **Web-шляхи** (фільтр за HTTP-кодом та інструментом), **Посилання** (клікабельні теги).
- Адаптивна верстка (на мобільних сайдбар відкривається кнопкою ☰).

## Безпека

- Порт лише на `127.0.0.1`; перевірка `Host` (`ALLOWED_HOSTS`) проти DNS-rebinding; CSRF-заголовок.
- Усі SQL-запити — підготовлені вирази PDO (`ATTR_EMULATE_PREPARES=false`).
- Фронтенд рендерить дані лише через `textContent` (без `innerHTML`); посилання приймаються лише
  `http(s)` (і на бекенді, і в DOM); зовнішні посилання з `rel="noopener noreferrer"`.
- Суворий CSP (`script-src 'self'`), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`.
- XML: `DOCTYPE` видаляється перед розбором, `LIBXML_NONET`, без підстановки сутностей (XXE).
- Аутентифікації немає — це локальний однокористувацький інструмент. Не відкривайте його в мережу
  без reverse-proxy з авторизацією.

## Структура

```text
docker-compose.yml, .env.example
docker/nginx/default.conf      nginx: статика, /api/* → PHP-FPM, 50M, security headers
docker/php/{Dockerfile,php.ini}
docker/mysql/init.sql          схема (InnoDB, utf8mb4, FULLTEXT, FK CASCADE) + стартові закладки
public/index.html, api.php     SPA і єдина точка входу API
public/assets/css/style.css    темна тема
public/assets/js/              api.js · ui.js · upload.js · app.js
src/autoload.php               PSR-4 (App\ → src/)
src/{Database,Router,Request,Response,HttpException,Validator,Schema}.php
src/Controllers/               Target, Item, Import, Search, Export
src/Parsers/                   ParserInterface, NmapXml, NmapJson, FfufJson, NucleiJsonl (+ Factory)
src/Services/                  MarkdownExporter, TargetRepository
samples/                       приклади звітів для перевірки імпорту
```
