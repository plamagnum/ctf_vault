FROM php:8.3-fpm-alpine

# dom, xml, simplexml, mbstring and libxml are compiled into the official image;
# pdo_mysql must be added. The final check fails the build if anything is missing.
RUN docker-php-ext-install -j"$(nproc)" pdo_mysql \
    && php -m | grep -qi '^pdo_mysql$' \
    && php -m | grep -qi '^dom$' \
    && php -m | grep -qi '^xml$' \
    && php -m | grep -qi '^simplexml$' \
    && php -m | grep -qi '^mbstring$'

COPY docker/php/php.ini /usr/local/etc/php/conf.d/zz-ctf-vault.ini

WORKDIR /var/www/html
COPY src/ ./src/
COPY public/ ./public/

USER www-data
