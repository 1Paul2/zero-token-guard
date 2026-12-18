#!/bin/bash
set -euo pipefail
chown -R www-data:www-data /var/www/app/uploads
chmod -R 750 /var/www/app/uploads
