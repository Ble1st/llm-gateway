#!/bin/sh
# privatius piper-tts Entrypoint (wird aus dem Containerfile in Exec-Form aufgerufen).
# umask 0111: die Socket-Datei im Shared-Volume entsteht mit 0666, Zugriff regelt der Ordner.
umask 0111
exec python3 -I /opt/piper/tts_server.py
