#!/bin/sh
# Materialisiert die Secrets aus der .env in Dateien unter /run/secrets (tmpfs).
# llmproxy liest sie dort per LLMPROXY_SECRETS_DIR (read_secret()).
set -eu
d="${LLMPROXY_SECRETS_DIR:-/run/secrets}"
umask 077
if [ -n "${MISTRAL_API_KEY:-}" ]; then
    printf '%s\n' "$MISTRAL_API_KEY" > "$d/mistral-api-key"
fi
# DLP-Geheimwerte: ein Wert pro Zeile; \n in der .env wird zu Zeilenumbruechen
if [ -n "${DLP_SECRETS:-}" ]; then
    printf '%b\n' "$DLP_SECRETS" > "$d/dlp-secrets"
fi
if [ -n "${PRIVATIUS_KOEDER:-}" ]; then
    printf '%b\n' "$PRIVATIUS_KOEDER" > "$d/privatius-koeder"
fi
exec python3 -I -B /opt/privatius/llmproxy/llmproxy.py
