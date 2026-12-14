# llm-gateway

Der LLM-Gateway (llmproxy **v2.9.0**) der privatius-hermes-Installation auf `privatius-aicore`.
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


## Stand auf privatius-aicore (2026-12-14): `container-stack/`

Die Dateien, mit denen der llmproxy auf dem Server tatsächlich läuft, liegen unter **`container-stack/`**
(Zielpfade wie auf dem Server, Liste mit Kurzbeschreibung in `container-stack/INHALT.md`):

- `home/hermes/.config/containers/systemd/llmproxy.container` und `hermes-gateway.pod` — Quadlets (Pod mit Hermes,
  signal-cli, Broker, Mail-Gateway, Radicale, Piper; Pod-Firewall in hermes-gateways: `etc/privatius/pod.nft`)
- `srv/hermes-stack/llmproxy.json` — Konfiguration (Token nur als SHA-256, Platzhalter statt privater Werte)
- `images/piper-tts/` + `piper-tts.container` — lokale Sprachausgabe (Piper, Socket statt Port) für Antworten
  als Sprachnachricht und für Telefonansagen

Übrige Teile der Installation: [hermes-gateways](https://github.com/Ble1st/hermes-gateways) (Gateways, Guard,
Plugins), [notification-gateway](https://github.com/Ble1st/notification-gateway) (Signal/Mail),
[privatius-tui](https://github.com/Ble1st/privatius-tui) (Host-Skripte, Menü, Überwachung, Backup, Updates).

## v2.8.0 — OCR, Embeddings, Bilder (2026-12-02)

Neue Endpunkte (`src/media.rs`). Köder, Notaus und Rate-Limit gelten wie beim Chat
(`vorpruefung()`), Kosten werden im Budget reserviert und gebucht. Freigabe je Client über
`endpoints` in der Config (z. B. `["chat", "ocr", "embeddings", "images"]`).

- `POST /v1/ocr` — nur `data:`-URLs, keine fremden Adressen, Body bis 28 MB; Preis `eur_per_page`
- `POST /v1/embeddings`
- `POST /v1/privatius/images` — Limits und Preis unter `images`
- **v2.8.1** — Mistral liefert statt einer `file_id` meist nur eine signierte URL. llmproxy holt sie ab,
  aber nur von `mistralaiblackforestprod.blob.core.windows.net` (https, Port 443, keine Weiterleitungen,
  kein API-Schluessel). Der Host muss in der Egress-Liste stehen.
- **v2.8.2** — Links werden aus der Bildunterschrift entfernt (dort stand die signierte URL).

## v2.7.x — Mistral-Kompatibilitaet und Streaming-Fix (2026-11-30)

Deployt als Podman-Quadlet im Pod `hermes-gateway` (siehe `deploy/quadlet/`), Image
`localhost/llmproxy-rust:2.7.2`, gebaut mit `podman build -f Containerfile.rust`.

- **v2.7.0** — Mistral-Upstream ist strikt (422 `extra_forbidden`): OpenAI-SDK-Felder
  (`user`, `metadata`, `store`, `web_search_options`, `logit_bias`) werden entfernt,
  Rolle `developer` -> `system`; `reasoning_effort` ausserhalb von
  `none/low/high/xhigh/max` (z. B. `medium`, Fehler 3051) wird auf `high` gesetzt;
  Upstream-Fehler werden mit Body auf stderr protokolliert.
- **v2.7.1** — Streaming-Fix: `stream_response` wertete nur String-Deltas in `content`
  aus. `tool_calls`-Deltas und Array-Content (Mistral-Thinking-Bloecke) gingen verloren,
  `finish_reason` war immer `stop` — der Agent sah "Empty response". Jetzt werden
  Tool-Call-Deltas je `index` zusammengesetzt (id/name/arguments), Thinking als
  `reasoning_content` weitergegeben und der echte `finish_reason` uebernommen
  (`tool_calls`, falls Tool-Calls vorhanden). Ausgangs-Guards und DLP-Schwaerzung
  pruefen jetzt auch die Tool-Argumente im Stream.
- **v2.7.2** — Felder in Nachrichten per Positivliste (`role`, `content`, `name`,
  `tool_calls`, `tool_call_id`, `prefix`): Agenten senden Reasoning aus dem Verlauf als
  `reasoning`/`reasoning_content`/`reasoning_details` zurueck, Mistral lehnte mit 422 ab.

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

## Rootless-Container (Podman-Quadlet, aktueller Betrieb)

- `deploy/quadlet/hermes-gateway.pod` — gemeinsamer Pod (Loopback geteilt mit hermes-agent,
  signal-broker, signal-rpc-filter, email-gateway), nur `127.0.0.1:8090` veroeffentlicht
- `deploy/quadlet/llmproxy.container` — `ReadOnly`, `DropCapability=all`, `no-new-privileges`;
  Config `/srv/hermes-stack/llmproxy.json`, Secrets `/srv/hermes-stack/secrets` (ro),
  Killswitch `/srv/hermes-stack/run/killswitch`
- Ablage: `~hermes/.config/containers/systemd/`, dann
  `systemctl --user daemon-reload && systemctl --user restart llmproxy`
- Build auf dem Server: Die Egress-Positivliste (`privatius-egress`) laesst fuer uid `hermes` nur
  Mistral/Signal/IONOS zu. Vor `podman build`/`pull` also `privatius-egress open 20`, danach
  `privatius-egress close`. llmproxy selbst braucht nur `api.mistral.ai`/`api.eu.mistral.ai`:443.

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


## Rust-Umbau (v2.6.0, `src/`)

Der Gateway ist komplett nach Rust portiert — als **drop-in-Ersatz** mit identischer
Config (`llmproxy.json`), identischen CLI-/Umgebungs-Schnittstellen
(`LLMPROXY_CONFIG`, `LLMPROXY_SECRETS_DIR`, gleiche Secrets-Dateien) und
identischen HTTP-Endpunkten (`/v1/chat/completions`, `/healthz`, `/metrics`):

    cargo build --release          # Binary: target/release/llmproxy
    cargo test --release          # 10 Unit-Tests (Injection, DLP, Pruefziffern)

Verifiziert mit denselben Integrationstests wie die Python-Fassung
(je `LLMPROXY_CMD=target/release/llmproxy`):

- `tests/integration.py` — 18/18 ok (Auth, Allowlist, Routing, Injection-Soft-Block,
  DLP-Schwaerzung, Cache, Client-Budget, Reserve, Moderation, Koeder, Session-Waechter,
  Killswitch, SSE-Streaming)
- notification-gateway `tests/integration_llm.py` — 11/11 ok (Alarmkette bis signal-cli)

Portiert: Token-Auth (konstante Zeit), Modell-Allowlist + model_map-Routing,
Injection-Erkennung (Normalisierung, Homoglyph-Faltung, Base64/Hex/ROT13), DLP mit
allen Pruefziffern (Luhn, IBAN, ISO-7064 MOD 11,10, KVNR, RVNR, ICAO 9303),
Befehls- und URL-Waechter, Moderations-Client (Fenster, Schwellen, jailbreaking),
Budget-Ledger (SQLite WAL + busy_timeout), Rate-/Loop-/Session-Waechter,
Antwort-Cache, Budget-Reserve nach priority, Koeder (Varianten + Sperre),
Killswitch, NOTAUS-Anforderung bei scharfem Koeder (koeder_spool -> privatius-notaus),
Notifier (Unix-Socket zum signal-broker), Buffered-SSE.

Bewusst NICHT portiert (Python-Fassung bleibt referenz- und betriebsbereit):
Spotlight/Fremdtext-Markierung, Moderation von Tool-Inhalten, Zweitmeinung
(suspect_review), Bildgenerierung, Tagesbericht/Selbsttest-CLI (Korpus),
SIGHUP-Reload, `rules_file` (wird nur geprueft, Muster sind eincompiliert),
sentence-/passthrough-Streaming.

Python (`opt/privatius/llmproxy/llmproxy.py`) bleibt bis auf Weiteres im Repo —
als Referenz fuer die nicht portierten Features und als Fallback.
