# Inhalt von `container-stack/` (aktueller Stand, Container-Betrieb)

Deploy-Dateien des llmproxy im Container-Betrieb (Quadlet, Pod, Konfig-Beispiel) und die lokale Sprachausgabe piper-tts.

Pfade entsprechen dem Ziel auf dem Server (`container-stack/usr/local/sbin/x` -> `/usr/local/sbin/x`,
`home/hermes/...` = Home des rootless-Nutzers hermes). Private Angaben sind durch Platzhalter in
spitzen Klammern ersetzt (`<BESITZER_NUMMER>`, `<SERVER_IP>`, …); Nutzer `besitzer` = uid 1000.
Automatisch erzeugt von `tools/oeffentlich-abgleich.py` im privaten Repo.

| Datei | Zweck (aus dem Dateikopf) |
|---|---|
| `home/hermes/.config/containers/systemd/hermes-gateway.pod` | Pod fuer den hermes-Stack: gemeinsames Netz (Loopback 8085/8086/8090/8000 intern) |
| `home/hermes/.config/containers/systemd/llmproxy.container` | llmproxy v2.6.0 (Rust) - Gateway zum LLM |
| `home/hermes/.config/containers/systemd/piper-tts.container` | privatius piper-tts (lokale Sprachausgabe, ohne Netz) |
| `images/piper-tts/Containerfile` | privatius piper-tts: lokale Sprachausgabe (Stimme Thorsten), laeuft mit Network=none |
| `images/piper-tts/entrypoint.sh` | Entrypoint des piper-tts-Images: umask 0111 (Socket 0666), dann exec des tts_server.py |
| `images/piper-tts/tts_server.py` | privatius piper-tts 1.0 (2026-12-04) — lokale Sprachausgabe für Hermes, ohne Netz. |
| `srv/hermes-stack/llmproxy.json` | listen": { |
