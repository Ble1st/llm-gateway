"""privatius piper-tts 1.0 (2026-12-04) — lokale Sprachausgabe für Hermes, ohne Netz.

Unix-Socket /run/tts/tts.sock, eine JSON-Zeile pro Anfrage:
  {"text": "...", "speed": 1.0}  ->  {"ok": true, "wav_b64": "...", "sekunden": 3.2}
Stimme: de_DE-thorsten-high (Piper, ONNX). Läuft in einem Container mit Network=none.
"""
import base64
import io
import json
import os
import socket
import threading
import wave

from piper import PiperVoice

SOCK = os.environ.get("TTS_SOCKET", "/run/tts/tts.sock")
MODELL = os.environ.get("TTS_MODEL", "/opt/piper/de_DE-thorsten-high.onnx")
MAX_TEXT = 4000
LOCK = threading.Lock()
VOICE = PiperVoice.load(MODELL)


def synth(text: str, speed: float) -> bytes:
    buf = io.BytesIO()
    with LOCK, wave.open(buf, "wb") as w:
        try:                                  # piper-tts >= 1.3
            from piper import SynthesisConfig
            VOICE.synthesize_wav(text, w, syn_config=SynthesisConfig(length_scale=1.0 / speed))
        except ImportError:                   # piper-tts 1.2
            VOICE.synthesize(text, w, length_scale=1.0 / speed)
    return buf.getvalue()


def handle(conn: socket.socket) -> None:
    with conn:
        conn.settimeout(30)
        try:
            line = conn.makefile("rb").readline(65536)
            req = json.loads(line)
            text = " ".join(str(req.get("text", "")).split())[:MAX_TEXT]
            speed = min(2.0, max(0.5, float(req.get("speed") or 1.0)))
            if not text:
                raise ValueError("text fehlt")
            conn.settimeout(300)
            wav = synth(text, speed)
            with wave.open(io.BytesIO(wav)) as w:
                sek = w.getnframes() / float(w.getframerate())
            out = {"ok": True, "wav_b64": base64.b64encode(wav).decode(), "sekunden": round(sek, 2)}
        except Exception as e:                # noqa: BLE001 - Fehler an den Client, Dienst läuft weiter
            out = {"ok": False, "error": type(e).__name__ + ": " + str(e)[:200]}
        try:
            conn.sendall(json.dumps(out).encode() + b"\n")
        except OSError:
            pass


def main() -> None:
    try:
        os.unlink(SOCK)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    alte_umask = os.umask(0o111)  # Socket-Datei 0666 (0777 & ~0111); Zugriff regelt der Ordner (nur Container von hermes)
    try:
        s.bind(SOCK)
    finally:
        os.umask(alte_umask)
    s.listen(8)
    print(json.dumps({"event": "start", "socket": SOCK, "modell": os.path.basename(MODELL)}), flush=True)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
