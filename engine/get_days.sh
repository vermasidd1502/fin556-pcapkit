#!/bin/bash
# get_days.sh - parse exactly the days you type, for one feed, into one folder. Picks the folder with the most space.
#   bash get_days.sh cme 20250331 20250403 20250404      (CME: NQ + contracts on channel 318)
#   bash get_days.sh iex 20250331 20250401               (IEX DEEP)
#   bash get_days.sh status                              (progress + days ready to download)
# Output: <folder>/<feed>_out/*.parquet and EXPORT_LIST.txt. Download those files, then delete them.
# Runs in the background; safe to re-run (finished days are skipped). Prints counts and sizes only.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
PY=python3; [ -x ~/letf_env/bin/python ] && PY=~/letf_env/bin/python

# the place with the most free space: home or /student_work/$USER
BASE=~/myproject
if [ -d "/student_work/$USER" ] && [ -w "/student_work/$USER" ]; then
  h=$(df -Pk ~ | awk 'NR==2{print $4}'); s=$(df -Pk "/student_work/$USER" | awk 'NR==2{print $4}')
  [ "$s" -gt "$h" ] && BASE="/student_work/$USER"
fi
mkdir -p "$BASE"

if [ "$1" = "status" ]; then
  for f in cme iex; do
    [ -f "$BASE/$f.log" ] || continue
    echo "== $f ($BASE/${f}_out)"; grep -E 'start:|ok in|INCOMPLETE|skipped|WAIT|STOP|ALL DONE' "$BASE/$f.log" | tail -6 | cut -c1-150
    [ -f "$BASE/${f}_out/EXPORT_LIST.txt" ] && grep -v '^#' "$BASE/${f}_out/EXPORT_LIST.txt" | awk '{print "  ready:", $1, $2, $3}'
  done
  df -h "$BASE" | tail -1; pgrep -fa overnight.py | head -2 | cut -c1-120 || echo "not running"; exit 0
fi

FEED="$1"; shift || true
DAYS=$(echo "$@" | tr ' ,' '\n\n' | grep -E '^2025[0-9]{4}$' | sort -u | paste -sd, -)
case "$FEED" in
  cme) VEN=(--venues glbx --iex-glob '') ;;
  iex) VEN=(--venues iex) ;;
  *) echo "usage: bash get_days.sh cme|iex YYYYMMDD [YYYYMMDD ...]   or   bash get_days.sh status"; exit 1 ;;
esac
[ -n "$DAYS" ] || { echo "give at least one day as YYYYMMDD"; exit 1; }
if pgrep -f overnight.py >/dev/null; then echo "a parse is already running - wait for it (bash get_days.sh status)"; exit 1; fi
FREE=$(df -Pk "$BASE" | awk 'NR==2{printf "%.1f", $4/1048576}')
echo "feed $FEED, days $DAYS"; echo "folder $BASE/${FEED}_out, free $FREE GB (need ~3-5 GB per CME day)"
[ -x "$HERE/itch_noii" ] || (cd "$HERE" && bash build.sh >/dev/null && g++ -O3 -std=c++17 -o itch_noii itch_noii.cpp)
$PY -c "import pyarrow, zstandard" 2>/dev/null || pip3 install --user -q pyarrow zstandard
cd "$HERE" && nohup $PY overnight.py --remote flat --work "$BASE/${FEED}_out" --state "$BASE/${FEED}_done.txt" \
  --days "$DAYS" "${VEN[@]}" --jobs 1 --min-free-gb 1.5 >> "$BASE/$FEED.log" 2>&1 &
sleep 3; grep "start:" "$BASE/$FEED.log" | tail -1 | cut -c1-120
echo "running. Check with: bash $HERE/get_days.sh status"
