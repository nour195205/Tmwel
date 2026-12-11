FROM php:8.3-apache

RUN docker-php-ext-install pdo_mysql \
    && a2enmod rewrite headers

# تحصين إعدادات PHP و Apache ومنع كشف النسخ أو الوصول للمجلدات الحساسة
RUN { \
        echo 'expose_php = Off'; \
        echo 'display_errors = Off'; \
        echo 'log_errors = On'; \
        echo 'session.cookie_httponly = 1'; \
        echo 'session.use_strict_mode = 1'; \
    } > /usr/local/etc/php/conf.d/security.ini \
    && { \
        echo 'ServerTokens Prod'; \
        echo 'ServerSignature Off'; \
        echo '<Directory /var/www/html>'; \
        echo '    Options -Indexes'; \
        echo '    AllowOverride All'; \
        echo '</Directory>'; \
        echo '<DirectoryMatch "^/var/www/html/(uploads|database|config|includes)">'; \
        echo '    Require all denied'; \
        echo '</DirectoryMatch>'; \
    } > /etc/apache2/conf-available/security-hardening.conf \
    && a2enconf security-hardening

WORKDIR /var/www/html
COPY . /var/www/html/

# تخزين المرفقات خارج مجلد الويب العام (/var/www/html)
ENV UPLOAD_DIR=/var/tamweel_storage/uploads
RUN mkdir -p /var/tamweel_storage/uploads/requests /var/tamweel_storage/uploads/kyc /var/tamweel_storage/uploads/kyb \
    && if [ -d /var/www/html/uploads/kyb ]; then cp -rn /var/www/html/uploads/kyb/* /var/tamweel_storage/uploads/kyb/ 2>/dev/null || true; fi \
    && chown -R www-data:www-data /var/tamweel_storage/uploads \
    && chmod -R 750 /var/tamweel_storage/uploads

EXPOSE 80

CMD ["sh", "-c", "sed -i \"s/Listen 80/Listen ${PORT:-80}/\" /etc/apache2/ports.conf && sed -i \"s/:80>/:${PORT:-80}>/\" /etc/apache2/sites-available/000-default.conf && exec apache2-foreground"]
