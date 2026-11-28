# llm-gateway

Der LLM-Gateway (llmproxy) der privatius-hermes-Installation auf `privatius-aicore`.
Einziger Weg vom Agenten zum Modell (Mistral EU): Policy, Budget, DLP, Köder-Erkennung.
Dazu der STT/TTS/OCR-Dienst `voxtral-stt`, der seinerseits nur über llmproxy darf.

Übernommen aus `Ble1st/privatius-hermes` (Stand 2026-11-24, llmproxy v2.5):

- `opt/privatius/llmproxy/llmproxy.py` — der Dienst (Ziel: `/opt/privatius/llmproxy/`)
- `systemd/llmproxy.service` — Unit (127.0.0.1:8090, systemd-creds für Keys)
- `systemd/llmproxy-report.service` — Tagesbericht per Signal (oneshot)
- `systemd/dropins/llmproxy.service.d/` — NetBird-DNS, Köder-Limits
- `opt/privatius/voxtral-stt/voxtral_stt.py` — Audio→Text, TTS, OCR (Ziel: `/opt/privatius/voxtral-stt/`)
- `systemd/voxtral-stt.service`, `systemd/sockets/voxtral-stt.socket`
- `etc/privatius/voxtral-stt.json` — Config (Ziel: `/etc/privatius/voxtral-stt.json`)

Keine Secrets: alle Zugangsdaten kommen zur Laufzeit aus `systemd-creds`
(`/etc/privatius/creds/mistral-api-key.cred`, `dlp-secrets.cred`).
Hintergrund und Hardening-Details: `privatius-hermes/docs/03-dienste.md`, `docs/04-credentials.md`.

## Rootless-Container

- `Containerfile` — Image `localhost/llmproxy:2.5` (python:3.12-slim, nur stdlib)
- `deploy/llmproxy.container` — Quadlet (rootless): PublishPort nur 127.0.0.1:8090,
  Secrets über `LLMPROXY_SECRETS_DIR` als Volume statt `LoadCredentialEncrypted`,
  State als Volume, Killswitch/NOTAUS als Host-Verzeichnisbindung
- Egress ohne Proxy/Squid: Host-nft-Allowlist pro uid des podman-Users
  (nur Mistral-EU-Endpunkte), wie bisher in `privatius-hermes/docs/05-firewall.md`
- Alarme laufen weiter über den Unix-Socket des notification-gateways
  (`/run/signal-broker/notify.sock`, geteiltes Socket-Verzeichnis; beide Container
  brauchen identische uid/gid- und Subuid-Mapping, damit SO_PEERCRED funktioniert)

