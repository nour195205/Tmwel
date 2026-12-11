@echo off
cd /d "%~dp0"
set "PHP_EXE=C:\Users\Public\TamweelRuntime\php\php.exe"
set "MARIADBD_EXE=C:\Users\Public\TamweelRuntime\mariadb\bin\mariadbd.exe"
set "MARIADB_DATA=C:\Users\Public\TamweelRuntime\mariadb-data"

if exist "%PHP_EXE%" if exist "%MARIADBD_EXE%" (
    echo Starting MariaDB 11.4 and PHP 8.3 on http://localhost:8080 ...
    tasklist /FI "IMAGENAME eq mariadbd.exe" 2>NUL | find /I "mariadbd.exe" >NUL
    if errorlevel 1 (
        start "Tamweel MariaDB" /MIN "%MARIADBD_EXE%" --datadir="%MARIADB_DATA%" --port=3306 --bind-address=127.0.0.1
        timeout /t 2 /nobreak >NUL
    )
    start "" http://localhost:8080/login.php
    "%PHP_EXE%" -S 127.0.0.1:8080 router.php
    goto :eof
)

echo Starting fallback Node server on http://localhost:8080 ...
start "" http://localhost:8080/login.php
node server.js
