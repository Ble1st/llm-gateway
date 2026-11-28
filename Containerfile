# llm-gateway (llmproxy v2.5) — rootless Container
# Build:  podman build -t localhost/llmproxy:2.5 .
# Nur Python-stdlib, kein pip-Install nötig.
FROM python:3.12-slim-bookworm

# Laufzeit-User im Container (interne uid/gid; Host-Mapping macht podman rootless)
RUN groupadd -g 1000 llmproxy && useradd -u 1000 -g 1000 -m -s /usr/sbin/nologin llmproxy \
    && mkdir -p /opt/privatius/llmproxy /var/lib/llmproxy /etc/privatius /run/secrets \
    && chown -R llmproxy:llmproxy /var/lib/llmproxy

COPY opt/privatius/llmproxy/llmproxy.py /opt/privatius/llmproxy/llmproxy.py
COPY deploy/secrets-from-env.sh /opt/privatius/llmproxy/secrets-from-env.sh
RUN chmod 0755 /opt/privatius/llmproxy/secrets-from-env.sh
USER 1000:1000
WORKDIR /opt/privatius/llmproxy
EXPOSE 8090

# Config, Secrets und State kommen als Volumes (siehe deploy/llmproxy.container):
#   /etc/privatius/llmproxy.json        Config
#   /run/secrets                        LLMPROXY_SECRETS_DIR (mistral-api-key, dlp-secrets, privatius-koeder)
#   /var/lib/llmproxy                   usage.db + audit.jsonl
#   /run/privatius-notaus               Killswitch/NOTAUS-Anforderung (Host-Kommunikation)
#   /run/signal-broker/notify.sock      Alarme -> notification-gateway (Socket-Dir per Volume)
ENV LLMPROXY_SECRETS_DIR=/run/secrets
VOLUME ["/var/lib/llmproxy"]

CMD ["python3", "-I", "-B", "/opt/privatius/llmproxy/llmproxy.py"]
