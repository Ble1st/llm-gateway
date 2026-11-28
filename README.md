# llm-gateway

Der LLM-Gateway (llmproxy **v2.6.0**) der privatius-hermes-Installation auf `privatius-aicore`.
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

## v2.6.0 — Update-faehige Regeln, Session-Waechter, Cache, Routing, Reserve

- **`rules_file`** (Config-Schluessel): Injection-/Befehlsmuster und Secret-Praefixe
  als JSON-Datei (`deploy/rules.example.json`) — bei jedem Start und SIGHUP-Reload neu
  geladen. Eingebaute Muster bleiben aktiv, gleichnamige werden ueberschrieben,
  `secret_prefixes`/`rot13_keys` ergaenzt. Neue Angriffsmuster brauchen damit
  keinen Code-Aenderung+Neustart mehr.
- **Session-Waechter** (`guardrails.session_guard`): zaehlt Guardrail-Bloecke pro
  Client im Zeitfenster, einmal Alarm je Fenster; `action: "block"` lehnt zusaetzlich ab.
  Metrik: `session_guard_signals_total`.
- **Zweitmeinung** (`guardrails.moderation.suspect_review`): nur geloggte, verdächtige
  Ausgaben (Exfil-URL im Inhalt, Degeneration) bekommen einen zusaetzlichen
  Moderations-Call ohne Gespraechs-Kontext.
- **Antwort-Cache** (`cache`): exakter Treffer auf dem Schlusskoerper (nach
  DLP/Moderation/Spotlight), nur nicht-streamende chat-Anfragen; Treffer kosten 0 EUR
  (`outcome "cache"` im Ledger, `cache_hits_total`). Default aus.
- **Modell-Routing** (`clients.<name>.model_map`): angefordertes Modell -> anderes
  Modell, Ziel muss freigegeben sein.
- **Budget-Reserve** (`limits.budget_reserve_at`, `clients.<name>.priority`): ab dem
  Anteil des Tagesbudgets werden nur noch priority-1-Clients zugelassen.
- **Multi-Instance-Ledger**: `busy_timeout` — mehrere Container koennen dasselbe
  State-Volume teilen (Budget gilt dann gemeinsam).
- **Selftest als Datei + Diff**: `selftest <config> --corpus DATEI --json` und
  `tools/selftest-diff.sh <config-alt> <config-neu>` — zeigt Regressionen
  (neu verpasste Angriffe / neue Fehlalarme) vor dem Reload.
- **Alerting**: `deploy/prometheus-alerts.yml` — Koeder, Killswitch, Budget,
  Moderations-Ausfall, Session-Waechter, Block-Haeufung.

## Integrationstest gegen simulierten Upstream

`tests/integration.py` (nur stdlib) startet einen Mock-Upstream in
OpenAI-API-Form (`/v1/chat/completions` mit und ohne `stream`, `/v1/moderations`,
`/v1/models`) und den llmproxy als echten Prozess mit eigener Config und eigenen
Secrets — dann 18 End-to-End-Pruefungen ueber HTTP:

    python3 tests/integration.py    # Exit 0 = ok

Geprueft: Auth (401/200), Modell-Allowlist, Routing (`model_map`),
Injection-Soft-Block, DLP-Schwaerzung in der Antwort, Antwort-Cache (kein
zweiter Upstream-Call, `/metrics`), Client-Budget, Budget-Reserve je priority,
Moderations-Block, Köder-Testtoken (403 ohne Sperre), Session-Wächter,
Killswitch an/aus, SSE-Streaming.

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

