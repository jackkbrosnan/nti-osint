FROM python:3.11-slim

# supercronic: purpose-built cron for containers (handles SIGTERM, logs to stdout)
ARG SUPERCRONIC_VERSION=0.2.33
ARG TARGETARCH=amd64
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -fsSL "https://github.com/aptible/supercronic/releases/download/v${SUPERCRONIC_VERSION}/supercronic-linux-${TARGETARCH}" \
       -o /usr/local/bin/supercronic \
    && chmod +x /usr/local/bin/supercronic \
    && apt-get purge -y --auto-remove curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Dependencies layer (cached unless pyproject.toml changes)
COPY pyproject.toml .
RUN pip install --no-cache-dir haversine requests

# Application source
COPY . .

RUN chmod +x /app/docker-entrypoint.sh

ENTRYPOINT ["/app/docker-entrypoint.sh"]
