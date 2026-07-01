#!/bin/sh
set -e

DB_PATH="${DB_PATH:-/data/nti_osint.db}"
RUN_HOUR="${RUN_HOUR:-7}"

echo "[entrypoint] Initializing database at ${DB_PATH} ..."
python /app/db/init_db.py --db "${DB_PATH}"

# Run immediately on first start if requested (useful for testing or fresh deploys)
if [ "${RUN_ON_START:-false}" = "true" ]; then
    echo "[entrypoint] RUN_ON_START=true -- running pipeline now ..."
    cd /app && python run.py
fi

echo "[entrypoint] Starting scheduler (daily at ${RUN_HOUR}:00 UTC) ..."
printf "0 %s * * * cd /app && python run.py\n" "${RUN_HOUR}" > /tmp/crontab
exec supercronic /tmp/crontab
