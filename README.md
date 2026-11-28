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

## Rootless-Container (Compose)

- `Containerfile` — Image `localhost/llmproxy:2.5` (python:3.12-slim, nur stdlib)
- `deploy/compose.yaml` — Port nur 127.0.0.1:8090, State/Config als Volumes,
  Killswitch/NOTAUS als Host-Bindung, `read_only`, `cap_drop: ALL`
- Secrets liegen als `deploy/.env` neben der Compose-Datei (nie im Repo, siehe
  `.gitignore` und `deploy/.env.example`). Der Entrypoint `deploy/secrets-from-env.sh`
  schreibt sie beim Start ins tmpfs `/run/secrets` — llmproxy liest sie dort per
  `LLMPROXY_SECRETS_DIR` (kein `LoadCredentialEncrypted` mehr)
- Egress ohne Proxy/Squid: Host-nft-Allowlist pro uid des Compose-Users
  (nur Mistral-EU-Endpunkte), wie bisher in `privatius-hermes/docs/05-firewall.md`
- Alarme laufen weiter über den Unix-Socket des notification-gateways
  (`/run/sockets/notify.sock`, geteiltes Socket-Verzeichnis `deploy/run/sockets`;
  beide Container laufen als interner uid 1000 mit identischem Rootless-Mapping,
  damit SO_PEERCRED funktioniert)

