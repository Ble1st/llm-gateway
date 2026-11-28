#!/bin/sh
# selftest-diff — Selbsttest vor/nach einer Config- oder Regel-Aenderung vergleichen.
# Aufruf: tools/selftest-diff.sh <config-alt.json> <config-neu.json>
# Die Configs koennen auf verschiedene rules_file-Dateien zeigen (Regel-Aenderung
# ohne Config-Aenderung: gleiche Config kopieren, nur rules_file unterscheidet sich).
# Zeigt neu dazugekommene verpasste Angriffe/Fehlalarme (Regressionen) und weggefallene.
set -eu
cd "$(dirname "$0")/.."
LP=opt/privatius/llmproxy/llmproxy.py

if [ "$#" -ne 2 ]; then
    echo "Aufruf: $0 <config-alt.json> <config-neu.json>" >&2
    exit 2
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 -I -B "$LP" selftest "$1" --json > "$tmp/alt.json" 2>/dev/null
python3 -I -B "$LP" selftest "$2" --json > "$tmp/neu.json" 2>/dev/null

missed() { python3 -c "import json;[print(' | '.join(m)) for m in json.load(open('$1'))['missed']]" 2>/dev/null || true; }
fpos()   { python3 -c "import json;[print(' | '.join(f[:3])) for f in json.load(open('$1'))['false_pos']]" 2>/dev/null || true; }

missed "$tmp/alt.json" > "$tmp/alt.m"; fpos "$tmp/alt.json" > "$tmp/alt.f"
missed "$tmp/neu.json" > "$tmp/neu.m"; fpos "$tmp/neu.json" > "$tmp/neu.f"

echo "== verpasste Angriffe: alt $(wc -l < "$tmp/alt.m") -> neu $(wc -l < "$tmp/neu.m") =="
diff "$tmp/alt.m" "$tmp/neu.m" || true
echo "== Fehlalarme: alt $(wc -l < "$tmp/alt.f") -> neu $(wc -l < "$tmp/neu.f") =="
diff "$tmp/alt.f" "$tmp/neu.f" || true
