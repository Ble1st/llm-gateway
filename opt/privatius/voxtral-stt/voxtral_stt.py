#!/usr/bin/python3
"""
voxtral-stt — Mediendienst: Sprache <-> Text und Dokument -> Text, über llmproxy -> Mistral (EU).
  op "transcribe" (Standard): Audio -> Text (Voxtral)
  op "speech":  Text -> Audio (Voxtral TTS, nur Preset-Stimmen, kein Stimmklonen)
  op "ocr":     PDF/Bild -> Text (Mistral OCR, nur eingebettete Daten)
  op "voices":  Preset-Stimmen auflisten (Einrichtung)

Ziel: /opt/privatius/voxtral-stt/voxtral_stt.py (root 0644), User stt.
Socket (Activation): /run/voxtral-stt/stt.sock, Gruppe stt-use (nur hermes).
Protokoll: {"audio_b64": "...", "filename": "x.ogg", "language": "de"} -> {"ok", "text", "language", "seconds"}

2026-11-15: Unbekannte Formate (z.B. rohes ADTS-AAC oder AMR von Android) werden mit ffmpeg
(EPEL ffmpeg-free) in Ogg/Opus 16 kHz mono umgewandelt, bevor sie an Voxtral gehen. ffmpeg läuft nur
über Pipes (protocol_whitelist pipe), mit Zeitlimit, in der Sandbox dieses Dienstes.

Warum ein eigener Dienst: Hermes bekommt keinen Audio-Zugang zu llmproxy (eigener
Client "stt" nur mit Endpunkt audio + eigenem Tagesbudget), Formate/Größe werden
vor dem Upload geprüft, Rate-Limits, Audit ohne Inhalte. Kein Internet (nur Loopback).

2026-11-24 (Sicherheitsreview):
  - ffmpeg bekommt das Eingabeformat explizit (-f) aus einer Allowlist, erkannt an den Magic Bytes
    (ADTS-AAC, AMR-NB/-WB, MPEG-Audio-Layer-III-Varianten). Unbekanntes wird abgelehnt statt von
    ffmpeg über alle Demuxer geprobt zu werden. Max. max_conversions (2) Umwandlungen gleichzeitig.
  - Speicher-DoS: Anfragen werden in Stücken gelesen (Stream-Limit 256 KiB statt 40 MB). Peer-Prüfung
    und eine Grenze gleichzeitiger Verbindungen pro uid (max_pending_per_uid, 6) greifen VOR dem
    Lesen; wird eine Anfrage größer als small_request_bytes (2 MiB, Telefon-Äußerungen bleiben
    darunter), prüft der Dienst VOR dem Weiterlesen das Rate-Limit (Transkription/OCR) und braucht
    einen von max_parallel (2) Plätzen für große Anfragen (Wartezeit max. queue_wait_s, 10 s).
    Hermes kann mit großen Uploads damit weder den Dienst (MemoryMax=320M) noch das Telefon lahmlegen.
"""
import asyncio, base64, json, os, re, secrets, signal, socket, struct, subprocess, sys, threading, time, urllib.request, urllib.error
from collections import deque

CFG = {
    "llmproxy": "http://127.0.0.1:8090/v1/audio/transcriptions",
    "llmproxy_base": "http://127.0.0.1:8090",
    "model": "voxtral-mini-latest",
    "tts_model": "voxtral-mini-tts-3-0",
    "tts_voice": "",
    "tts_max_chars": 4000,
    "tts_rate_per_hour": 40,
    "tts_rate_per_day": 200,
    "ocr_model": "mistral-ocr-latest",
    "ocr_max_bytes": 20_000_000,
    "ocr_rate_per_hour": 20,
    "ocr_rate_per_day": 60,
    "config_path": "/etc/privatius/voxtral-stt.json",
    "language": "de",
    "max_bytes": 20_000_000,
    "rate_per_hour": 30,
    "rate_per_day": 150,
    "audit_path": "/var/lib/voxtral-stt/audit.jsonl",
    "allowed_peer_uids": [1000, 978],   # 1000 hermes, 978 voicebr (Telefon, 2026-11-19)
    # 2026-11-24 (Sicherheitsreview): Grenzen gegen Speicher-DoS (MemoryMax=320M). Vorher las jede
    # Verbindung bis zu 40 MB, ohne Grenze für parallele Verbindungen, und das Rate-Limit griff erst
    # NACH dem Lesen — ein paar parallele Uploads beendeten den Dienst, auch fürs Telefon.
    "max_parallel": 2,                 # große Anfragen (> small_request_bytes) gleichzeitig
    "max_pending_per_uid": 6,          # offene Verbindungen je uid (geprüft vor dem Lesen)
    "small_request_bytes": 2 * 1024 * 1024,   # bis hierher ohne Groß-Platz (Telefon: max. ~1,3 MB)
    "queue_wait_s": 10,                # so lange auf einen freien Groß-Platz warten, dann ablehnen
    "max_conversions": 2,              # gleichzeitige ffmpeg-Umwandlungen
}
MAGIC = ((b"OggS", "ogg"), (b"ID3", "mp3"), (b"\xff\xfb", "mp3"), (b"\xff\xf3", "mp3"), (b"\xff\xf2", "mp3"),
         (b"RIFF", "wav"), (b"fLaC", "flac"))


def kind(data: bytes):
    for m, k in MAGIC:
        if data.startswith(m):
            return None if k == "wav" and data[8:12] != b"WAVE" else k
    if data[4:8] == b"ftyp":
        return "m4a"
    if data[:4] == b"\x1a\x45\xdf\xa3":
        return "webm"
    return None


FFMPEG = "/usr/bin/ffmpeg"
# 2026-11-24 (Sicherheitsreview): Demuxer, die ffmpeg überhaupt sehen darf. Vorher lief ffmpeg ohne -f
# und probte Angreifer-Audio gegen ALLE eingebauten Demuxer (große Angriffsfläche). Die direkt an
# Voxtral gehenden Formate (MAGIC: ogg, mp3, wav, flac, m4a, webm) brauchen ffmpeg nicht.
FFMPEG_FORMATS = ("aac", "amr", "mp3")
_CONV_SEM = None                        # threading.BoundedSemaphore(max_conversions), lazy


def ffmpeg_format(data: bytes):
    """2026-11-24 (Sicherheitsreview): ffmpeg-Demuxer aus den Magic Bytes, nur aus FFMPEG_FORMATS; sonst None.
      ADTS-AAC  : 12 Bit Sync 0xFFF, Layer-Bits 00      (rohes AAC, z. B. Android-Aufnahmen)
      AMR       : "#!AMR\n" (NB) bzw. "#!AMR-WB\n" (WB) (Android/3GPP-Sprachaufnahmen)
      MPEG-Audio: 11 Bit Sync, Layer III, Version != reserviert — Varianten, die MAGIC nicht kennt
                  (z. B. mit CRC 0xFFFA, MPEG-2.5 0xFFE2/0xFFE3)"""
    if data.startswith(b"#!AMR\n") or data.startswith(b"#!AMR-WB\n"):
        return "amr"
    if len(data) >= 2 and data[0] == 0xFF:
        b1 = data[1]
        if (b1 & 0xF6) == 0xF0:                                 # 1111 x00x -> ADTS
            return "aac"
        if (b1 & 0xE0) == 0xE0 and ((b1 >> 3) & 3) != 1 and ((b1 >> 1) & 3) == 1:
            return "mp3"
    return None


def _conv_sem():
    global _CONV_SEM
    if _CONV_SEM is None:
        _CONV_SEM = threading.BoundedSemaphore(max(1, int(CFG["max_conversions"])))
    return _CONV_SEM


def convert_audio(audio: bytes, fmt: str, timeout: float = 90) -> bytes:
    """Audio im Format fmt (aus FFMPEG_FORMATS) -> Ogg/Opus 16 kHz mono (max. 15 min).
    ValueError, wenn das Format nicht erlaubt ist oder ffmpeg es nicht lesen kann."""
    # 2026-11-24 (Sicherheitsreview): nur erlaubte Demuxer, explizit per -f (vor -i) — kein Probing.
    if fmt not in FFMPEG_FORMATS:
        raise ValueError("kein unterstütztes Audioformat")
    if not os.path.exists(FFMPEG):
        raise ValueError("kein unterstütztes Audioformat (ffmpeg fehlt)")
    # 2026-11-24 (Sicherheitsreview): höchstens max_conversions ffmpeg gleichzeitig (CPU/Speicher).
    sem = _conv_sem()
    if not sem.acquire(timeout=CFG["queue_wait_s"]):
        raise ValueError("Audio-Umwandlung ausgelastet, bitte später erneut")
    try:
        p = subprocess.run([FFMPEG, "-hide_banner", "-loglevel", "error", "-nostdin",
                            "-protocol_whitelist", "pipe", "-f", fmt,
                            "-i", "pipe:0", "-t", "900", "-vn", "-ac", "1", "-ar", "16000",
                            "-c:a", "libopus", "-b:a", "32k", "-f", "ogg", "pipe:1"],
                           input=audio, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValueError("Audio-Umwandlung dauerte zu lange")
    finally:
        sem.release()
    if p.returncode != 0 or len(p.stdout) < 100:
        raise ValueError("kein unterstütztes Audioformat")
    return p.stdout


def prepare_audio(audio: bytes):
    """-> (audio, kind). Bekannte Formate unverändert, erlaubte andere über ffmpeg nach ogg, Rest: ValueError."""
    k = kind(audio)
    if k:
        return audio, k
    fmt = ffmpeg_format(audio)          # 2026-11-24 (Sicherheitsreview): Allowlist statt Probing
    if not fmt:
        raise ValueError("kein unterstütztes Audioformat")
    return convert_audio(audio, fmt), "ogg"


OCR_KINDS = ((b"%PDF-", "application/pdf"), (b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"))


def ocr_kind(data: bytes):
    for m, k in OCR_KINDS:
        if data.startswith(m):
            return k
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


class _Done(Exception):
    def __init__(self, resp):
        self.resp = resp


def load_overrides():
    """Optionale Einstellungen (Stimme, Modelle, Limits) aus /etc/privatius/voxtral-stt.json."""
    try:
        with open(CFG["config_path"]) as f:
            o = json.load(f)
    except FileNotFoundError:
        return
    for k, v in o.items():
        if k in CFG and k not in ("allowed_peer_uids", "llmproxy", "llmproxy_base", "config_path") \
                and type(v) is type(CFG[k]):
            CFG[k] = v


class Svc:
    def __init__(self, token: str):
        self.token = token
        self.h, self.d = deque(), deque()
        self.rl = {}
        # 2026-11-24 (Sicherheitsreview): Plätze für große Anfragen und offene Verbindungen je uid.
        self.big = asyncio.Semaphore(max(1, int(CFG["max_parallel"])))
        self.pending = {}

    def audit(self, ev, **kw):
        line = json.dumps({"ts": round(time.time(), 3), "event": ev, **{k: v for k, v in kw.items() if v is not None}},
                          ensure_ascii=False)
        print(line, flush=True)
        try:
            with open(CFG["audit_path"], "a") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def rate_ok(self):
        now = time.monotonic()
        for dq, win in ((self.h, 3600), (self.d, 86400)):
            while dq and now - dq[0] > win:
                dq.popleft()
        if len(self.h) >= CFG["rate_per_hour"] or len(self.d) >= CFG["rate_per_day"]:
            return False
        self.h.append(now); self.d.append(now)
        return True

    @staticmethod
    def _rate_room(h, d, per_hour, per_day) -> bool:
        """2026-11-24 (Sicherheitsreview): Platz im Rate-Limit, OHNE ihn zu verbrauchen (Vorabprüfung)."""
        now = time.monotonic()
        nh = sum(1 for t in h if now - t <= 3600)
        nd = sum(1 for t in d if now - t <= 86400)
        return nh < per_hour and nd < per_day

    def big_rate_room(self) -> bool:
        """Darf überhaupt noch eine große Anfrage (Transkription oder OCR) durch? Vor dem Weiterlesen."""
        if self._rate_room(self.h, self.d, CFG["rate_per_hour"], CFG["rate_per_day"]):
            return True
        h, d = self.rl.get("ocr", ((), ()))
        return self._rate_room(h, d, CFG["ocr_rate_per_hour"], CFG["ocr_rate_per_day"])

    async def read_request(self, reader) -> tuple:
        """2026-11-24 (Sicherheitsreview): JSON-Zeile in Stücken lesen statt readline() mit 40-MB-Limit.
        Bis small_request_bytes ohne weitere Prüfung; darüber erst Rate-Limit-Vorabprüfung, dann ein
        Groß-Platz (Semaphore). -> (Zeile, hält_Groß-Platz). Gesamtgröße: base64 der größeren Grenze
        (max_bytes/ocr_max_bytes) plus 64 KiB JSON."""
        limit = (max(CFG["max_bytes"], CFG["ocr_max_bytes"]) * 4) // 3 + 4 + 65536
        buf = bytearray()
        big = False
        deadline = time.monotonic() + 30
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise asyncio.TimeoutError()
                chunk = await asyncio.wait_for(reader.read(65536), left)
                if not chunk:
                    break
                i = chunk.find(b"\n")
                if i >= 0:
                    chunk = chunk[:i]
                buf += chunk
                if len(buf) > limit:
                    raise ValueError("Anfrage zu groß")
                if not big and len(buf) > CFG["small_request_bytes"]:
                    if not self.big_rate_room():
                        raise ValueError("Rate-Limit erreicht")
                    t = time.monotonic()
                    try:
                        await asyncio.wait_for(self.big.acquire(), CFG["queue_wait_s"])
                    except asyncio.TimeoutError:
                        raise ValueError("ausgelastet, bitte später erneut")
                    big = True
                    deadline += time.monotonic() - t      # Wartezeit zählt nicht zur Lesezeit
                if i >= 0:
                    break
        except BaseException:
            if big:
                self.big.release()
            raise
        return buf, big

    def rate_ok_op(self, op: str) -> bool:
        now = time.monotonic()
        h, d = self.rl.setdefault(op, (deque(), deque()))
        for dq, win in ((h, 3600), (d, 86400)):
            while dq and now - dq[0] > win:
                dq.popleft()
        if len(h) >= CFG[f"{op}_rate_per_hour"] or len(d) >= CFG[f"{op}_rate_per_day"]:
            return False
        h.append(now); d.append(now)
        return True

    def _json(self, path: str, payload: dict | None, timeout: float, body: bytes | None = None) -> dict:
        # body: fertig serialisiertes JSON (2026-11-24, Sicherheitsreview: OCR ohne Zusatzkopien)
        data = body if body is not None else (None if payload is None else json.dumps(payload, ensure_ascii=False).encode())
        req = urllib.request.Request(CFG["llmproxy_base"] + path, data=data, method="GET" if data is None else "POST",
                                     headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with op.open(req, timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("error", {})
                msg = msg.get("message") if isinstance(msg, dict) else str(msg)
            except Exception:
                msg = ""
            raise RuntimeError(f"llmproxy {e.code}: {msg}"[:200])

    def op_speech(self, req: dict, uid: int) -> dict:
        text = str(req.get("text") or "").strip()
        if not text:
            raise ValueError("Text fehlt")
        if len(text) > CFG["tts_max_chars"]:
            raise ValueError(f"Text länger als {CFG['tts_max_chars']} Zeichen")
        voice = str(req.get("voice") or CFG["tts_voice"] or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", voice):
            raise ValueError("keine Stimme konfiguriert (tts_voice)")
        fmt = req.get("format") or "mp3"
        if fmt not in ("mp3", "opus", "wav", "flac"):
            fmt = "mp3"
        if not self.rate_ok_op("tts"):
            raise ValueError("Rate-Limit für Sprachausgabe erreicht")
        t0 = time.monotonic()
        j = self._json("/v1/audio/speech", {"model": CFG["tts_model"], "input": text, "voice_id": voice,
                                            "response_format": fmt}, 180)
        audio = base64.b64decode(j.get("audio_data") or "")
        if not audio:
            raise RuntimeError("leere Audioantwort")
        self.audit("speech", peer=uid, chars=len(text), voice=voice, format=fmt, bytes=len(audio),
                   ms=int((time.monotonic() - t0) * 1000))
        return {"ok": True, "audio_b64": base64.b64encode(audio).decode(), "format": fmt}

    def op_ocr(self, req: dict, uid: int) -> dict:
        # 2026-11-24 (Sicherheitsreview): Speicher. Vorher lagen Eingabe-base64, Rohdaten, neu kodiertes
        # base64, Daten-URL und JSON-Text gleichzeitig im Speicher (gemessen ~190 MB für 20 MB, zwei
        # parallel > MemoryMax=320M). Jetzt: das (mit validate=True geprüfte) Eingabe-base64 wird direkt
        # in den JSON-Body übernommen, die Rohdaten nur zur Prüfung dekodiert und gleich verworfen.
        b64 = req.pop("data_b64", None) or ""
        data = base64.b64decode(b64, validate=True)
        if not data or len(data) > CFG["ocr_max_bytes"]:
            raise ValueError(f"Datei fehlt oder größer als {CFG['ocr_max_bytes'] // 1_000_000} MB")
        mime = ocr_kind(data)
        size = len(data)
        del data
        if not mime:
            raise ValueError("Format nicht unterstützt (PDF, PNG, JPEG, WebP)")
        if not self.rate_ok_op("ocr"):
            raise ValueError("Rate-Limit für Texterkennung erreicht")
        t0 = time.monotonic()
        typ = "document_url" if mime == "application/pdf" else "image_url"
        # Gleiches JSON wie json.dumps({... typ: url}): base64 und "data:<mime>;base64," brauchen kein Escaping.
        pre, post = json.dumps({"model": CFG["ocr_model"], "document": {"type": typ, typ: "\x01"}},
                               ensure_ascii=False).split('"\\u0001"')
        if isinstance(b64, str):
            b64 = b64.encode("ascii")
        body = b"".join((pre.encode(), f'"data:{mime};base64,'.encode(), b64, b'"', post.encode()))
        del b64
        j = self._json("/v1/ocr", None, 300, body=body)
        del body
        pages = [str(p.get("markdown") or "") for p in (j.get("pages") or []) if isinstance(p, dict)]
        self.audit("ocr", peer=uid, mime=mime, bytes=size, pages=len(pages), chars=sum(map(len, pages)),
                   ms=int((time.monotonic() - t0) * 1000))
        return {"ok": True, "mime": mime, "pages": pages}

    def op_voices(self, req: dict, uid: int) -> dict:
        lang = str(req.get("language") or "")
        q = f"?language={lang}" if re.fullmatch(r"[a-z]{2}(-[A-Z]{2})?", lang) else ""
        return {"ok": True, "voices": self._json("/v1/audio/voices" + q, None, 30).get("data", [])}

    def transcribe(self, audio: bytes, k: str, lang: str) -> dict:
        bd = "vx" + secrets.token_hex(12)
        head = (f'--{bd}\r\nContent-Disposition: form-data; name="model"\r\n\r\n{CFG["model"]}\r\n'
                f'--{bd}\r\nContent-Disposition: form-data; name="language"\r\n\r\n{lang}\r\n'
                f'--{bd}\r\nContent-Disposition: form-data; name="file"; filename="audio.{k}"\r\n'
                f'Content-Type: application/octet-stream\r\n\r\n').encode()
        # 2026-11-24 (Sicherheitsreview): eine Kopie statt zwei (a + b + c kopiert das Audio zweimal).
        body = b"".join((head, audio, f"\r\n--{bd}--\r\n".encode()))
        req = urllib.request.Request(CFG["llmproxy"], data=body, method="POST", headers={
            "Authorization": "Bearer " + self.token, "Content-Type": f"multipart/form-data; boundary={bd}"})
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with op.open(req, timeout=200) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("error", {})
                msg = msg.get("message") if isinstance(msg, dict) else str(msg)
            except Exception:
                msg = ""
            raise RuntimeError(f"llmproxy {e.code}: {msg}"[:200])

    async def handle(self, reader, writer):
        uid, t0 = -1, time.monotonic()
        counted, big = False, False
        try:
            s = writer.get_extra_info("socket")
            _, uid, _ = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if CFG["allowed_peer_uids"] and uid not in CFG["allowed_peer_uids"]:
                raise ValueError("nicht berechtigt")
            # 2026-11-24 (Sicherheitsreview): offene Verbindungen je uid begrenzen, VOR dem Lesen.
            if self.pending.get(uid, 0) >= CFG["max_pending_per_uid"]:
                raise ValueError("zu viele gleichzeitige Anfragen")
            self.pending[uid] = self.pending.get(uid, 0) + 1
            counted = True
            line, big = await self.read_request(reader)
            # Speicher früh freigeben: erst dekodieren und den Puffer abgeben, dann parsen — sonst liegen
            # Puffer, dekodierter Text und der base64-Wert (je ~27 MB) gleichzeitig im Speicher.
            line = line.decode("utf-8")
            req = json.loads(line)
            del line
            if not isinstance(req, dict):
                raise ValueError("JSON-Objekt erwartet")
            op = req.get("op") or "transcribe"
            if op in ("speech", "ocr", "voices"):
                fn = getattr(self, "op_" + op)
                resp = await asyncio.get_running_loop().run_in_executor(None, fn, req, uid)
                raise _Done(resp)
            if op != "transcribe":
                raise ValueError("unbekannte Operation")
            audio = base64.b64decode(req.pop("audio_b64", None) or "", validate=True)
            if not audio or len(audio) > CFG["max_bytes"]:
                raise ValueError(f"Audio fehlt oder größer als {CFG['max_bytes']} Bytes")
            if not self.rate_ok():
                raise ValueError("Rate-Limit für Spracherkennung erreicht")
            k0 = kind(audio)
            audio, k = await asyncio.get_running_loop().run_in_executor(None, prepare_audio, audio)
            lang = str(req.get("language") or CFG["language"])
            if not re.fullmatch(r"[a-z]{2}", lang):
                lang = CFG["language"]
            j = await asyncio.get_running_loop().run_in_executor(None, self.transcribe, audio, k, lang)
            secs = (j.get("usage") or {}).get("prompt_audio_seconds")
            self.audit("transcribed", peer=uid, kind=k if k0 else "konvertiert", bytes=len(audio), seconds=secs,
                       chars=len(j.get("text") or ""), ms=int((time.monotonic() - t0) * 1000))
            resp = {"ok": True, "text": j.get("text") or "", "language": j.get("language"), "seconds": secs}
        except _Done as d:
            resp = d.resp
        except (ValueError, RuntimeError, asyncio.TimeoutError) as e:
            self.audit("error", peer=uid, error=str(e)[:200])
            resp = {"ok": False, "error": str(e)[:200]}
        except Exception as e:
            self.audit("error", peer=uid, error=f"{type(e).__name__}"[:200])
            resp = {"ok": False, "error": "interner Fehler"}
        finally:
            if big:
                self.big.release()
            if counted:
                self.pending[uid] -= 1
                if self.pending[uid] <= 0:
                    del self.pending[uid]
        try:
            writer.write(json.dumps(resp, ensure_ascii=False).encode() + b"\n")
            await writer.drain()
        except Exception:
            pass
        writer.close()


def _read_token(path: str) -> str:
    with open(path) as f:
        return f.read().strip()


async def main_async():
    load_overrides()
    cred = os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", ""), "llmproxy-token")
    token = await asyncio.to_thread(_read_token, cred)
    svc = Svc(token)
    sock = socket.socket(fileno=3)
    sock.setblocking(False)
    # 2026-11-24 (Sicherheitsreview): kleines Stream-Limit; vorher max_bytes*2 = 40 MB, und asyncio puffert
    # bis zum Doppelten davon je Verbindung, bevor es das Lesen pausiert. Gelesen wird in read_request().
    srv = await asyncio.start_unix_server(svc.handle, sock=sock, limit=256 * 1024)
    stop = asyncio.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(s, stop.set)
    svc.audit("start", model=CFG["model"], tts=CFG["tts_model"], voice=CFG["tts_voice"] or None, ocr=CFG["ocr_model"])
    a = os.environ.get("NOTIFY_SOCKET")
    if a:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as n:
            n.connect("\0" + a[1:] if a.startswith("@") else a)
            n.sendall(b"READY=1")
    await stop.wait()
    srv.close()


if __name__ == "__main__":
    asyncio.run(main_async())
