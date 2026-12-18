#!/bin/bash
# cme_filter.sh - run ON THE LAB VM. Reads each day's raw CME captures ONCE and keeps only the channels we study:
#   310, 318 = CME equity index futures (ES; NQ, MNQ, MES, all months, spreads)
#   360 = COMEX metals (gold, silver, copper)
#   382 = NYMEX crude and products (CL, MCL, gasoline RB, heating oil HO)
#   386 = NYMEX natural gas
#   (identified from prices in the Apr 2 data: gold 3151.8, silver 34.34, copper 5.03, crude 71.22, gas 3.96, ES 5669)
# Step 1 (filter): one small file per day, <BASE>/cme_filtered/glbx_<day>.pcap.zst, that every parser reads like the
#   raw files (tested: byte-identical parser output).
# Step 2 (parse, automatic once <BASE>/cme_secids.txt exists, one LABEL=SecurityID per line): mdp3_fast3 keeps only
#   those contracts and writes, per day:
#     cme_trades_<day>.parquet  ts_recv_ns, ts_event_ns (matching engine), ts_send_ns, flags, symbol, price, size,
#                               aggressor, num_orders, rpt_seq, action
#     cme_book_<day>.parquet    the same three timestamps + top DEPTH levels (default 5) at every book change
#   then deletes the CSVs and the filtered capture (KEEP_PCAP=1 keeps it). Prices use display factor 0.01, which is
#   right for NQ/ES/CL; other contracts are rescaled later from their known price level.
#
#   bash cme_filter.sh test 20250402              one day + what is on each channel (counts only) + size and time
#   bash cme_filter.sh run 20250324 20250325 ...  days one after another, in the background; finished days skipped
#   bash cme_filter.sh parse 20250402             parse days that are already filtered
#   bash cme_filter.sh status                     progress, sizes, free disk
#   CHANNELS=318,382 bash cme_filter.sh run ...   a smaller channel set
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
CHANNELS="${CHANNELS:-310,318,360,382,386}"; READERS="${READERS:-16}"; RAW="${RAW:-/db_pcaps/glbx_pcaps}"; MIN_FREE_GB="${MIN_FREE_GB:-1.5}"
DEPTH="${DEPTH:-5}"; PY=python3; [ -x ~/letf_env/bin/python ] && PY=~/letf_env/bin/python
BASE="${BASE:-$HOME/myproject}"
if [ -z "$BASE_FIXED" ] && [ -d "/student_work/$USER" ] && [ -w "/student_work/$USER" ]; then
  h=$(df -Pk ~ | awk 'NR==2{print $4}'); s=$(df -Pk "/student_work/$USER" | awk 'NR==2{print $4}')
  [ "$s" -gt "$h" ] && BASE="/student_work/$USER"
fi
OUT="$BASE/cme_filtered"; LOG="$BASE/cme_filter.log"; DONE="$BASE/cme_filter_done.txt"; SECIDS="$BASE/cme_secids.txt"
mkdir -p "$OUT"; touch "$DONE"
free_gb() { df -Pk "$OUT" | awk 'NR==2{printf "%.1f", $4/1048576}'; }
[ -x "$HERE/pcap_filter" ] && [ -x "$HERE/mdp3_fast3" ] || (cd "$HERE" && bash build.sh >/dev/null)
[ -x "$HERE/pcap_filter" ] || { echo "pcap_filter did not build (needs libzstd)"; exit 1; }

one_day() {   # $1 = YYYYMMDD
  d=$1; f="$OUT/glbx_$d.pcap.zst"
  grep -qx "$d" "$DONE" && { echo "$d already done"; return 0; }
  ls "$RAW/$d"/*.pcap.zst >/dev/null 2>&1 || { echo "$(date '+%m-%d %H:%M') $d no raw CME files - skipped"; return 0; }
  awk -v f="$(free_gb)" -v m=$MIN_FREE_GB 'BEGIN{exit !(f < m)}' && { echo "$(date '+%m-%d %H:%M') STOP: free disk $(free_gb) GB"; return 1; }
  rawgb=$(du -scL "$RAW/$d"/*.pcap.zst | tail -1 | awk '{printf "%.0f", $1/1048576}')
  echo "$(date '+%m-%d %H:%M') $d start: $(ls "$RAW/$d"/*.pcap.zst | wc -l) files, $rawgb GB raw, free $(free_gb) GB"
  t0=$(date +%s)
  # watchdog: stop this day if the disk gets close to full while writing
  ( while sleep 30; do awk -v f="$(free_gb)" -v m=$MIN_FREE_GB 'BEGIN{exit !(f < m)}' && pkill -f "pcap_filter.*glbx_$d" && break; done ) & wd=$!; disown $wd 2>/dev/null || true
  if nice -n 10 "$HERE/pcap_filter" --feed mdp3 --channels "$CHANNELS" --readers "$READERS" --out "$f.part" \
       -- $(ls "$RAW/$d"/*.pcap.zst | sort) 2> "$OUT/.err_$d"; then
    kill $wd 2>/dev/null || true
    mv "$f.part" "$f"; echo "$d" >> "$DONE"
    echo "$(date '+%m-%d %H:%M') $d ok in $(( ($(date +%s) - t0) / 60 )) min: $(du -h "$f" | cut -f1) - $(tail -2 "$OUT/.err_$d" | head -1 | cut -c1-120)"
    rm -f "$OUT/.err_$d"
  else
    kill $wd 2>/dev/null || true
    rm -f "$f.part"; echo "$(date '+%m-%d %H:%M') $d INCOMPLETE - $(tail -1 "$OUT/.err_$d" | cut -c1-120)"; return 1
  fi
}

parse_day() {   # $1 = YYYYMMDD: filtered capture -> two Parquet files for the contracts in cme_secids.txt
  d=$1; f="$OUT/glbx_$d.pcap.zst"
  [ -f "$SECIDS" ] || { echo "$d filtered; no $SECIDS yet, so not parsed"; return 0; }
  [ -f "$OUT/cme_trades_$d.parquet" ] && { echo "$d already parsed"; return 0; }
  [ -f "$f" ] || { echo "$d: no filtered file to parse"; return 1; }
  ids=$(grep -E '^[A-Za-z0-9_]+=[0-9]+' "$SECIDS" | tr -d ' ' | paste -sd, -)
  t0=$(date +%s); b="$OUT/.p_$d"
  nice -n 10 "$HERE/mdp3_fast3" --secids "$ids" --display-factor 0.01 --depth "$DEPTH" --threads 32 --out "$b" -- "$f" 2> "$OUT/.perr_$d" \
    || { echo "$(date '+%m-%d %H:%M') $d PARSE FAILED - $(tail -1 "$OUT/.perr_$d" | cut -c1-120)"; rm -f "$b"_*; return 1; }
  $PY - "$b" "$OUT" "$d" <<'PYEOF' || { echo "$(date '+%m-%d %H:%M') $d PARQUET FAILED"; rm -f "$b"_*; return 1; }
import sys, pyarrow.csv as pc, pyarrow.parquet as pq
b, out, d = sys.argv[1:]
for src, dst in (("_trades.csv", "cme_trades_"), ("_bbo.csv", "cme_book_")):
    t = pc.read_csv(b + src, convert_options=pc.ConvertOptions(strings_can_be_null=False))
    pq.write_table(t, f"{out}/.{dst}{d}.parquet", compression="zstd", compression_level=9)
    import os; os.replace(f"{out}/.{dst}{d}.parquet", f"{out}/{dst}{d}.parquet")
    print(f"{dst}{d}.parquet rows={t.num_rows}")
PYEOF
  rm -f "$b"_* "$OUT/.perr_$d"
  [ "$KEEP_PCAP" = 1 ] || rm -f "$f"
  echo "$(date '+%m-%d %H:%M') $d parsed in $(( ($(date +%s) - t0) / 60 )) min: $(du -ch "$OUT"/cme_*_"$d".parquet | tail -1 | cut -f1)"
}

case "$1" in
  test)
    [ -n "$2" ] || { echo "usage: bash cme_filter.sh test YYYYMMDD"; exit 1; }
    pgrep -f "pcap_filter --feed mdp3" >/dev/null && { echo "a filter is already running"; exit 1; }
    one_day "$2" | tee -a "$LOG"
    f="$OUT/glbx_$2.pcap.zst"; [ -f "$f" ] || exit 1
    PY=python3; [ -x ~/letf_env/bin/python ] && PY=~/letf_env/bin/python
    for p in $(echo "$CHANNELS" | tr ',' ' '); do
      echo "== channel $p: busiest contracts (counts only; prices in display units x100)"
      $PY "$HERE/find_cme_secids.py" --port $((14000 + p)) --top 10 --max-packets 20000000 "$f" | tail -11
    done ;;
  run)
    shift; DAYS=$(echo "$@" | tr ' ,' '\n\n' | grep -E '^2025[0-9]{4}$' | sort -u | tr '\n' ' ')
    [ -n "$DAYS" ] || { echo "give days as YYYYMMDD"; exit 1; }
    pgrep -f "pcap_filter --feed mdp3" >/dev/null && { echo "a filter is already running (bash cme_filter.sh status)"; exit 1; }
    echo "days: $DAYS -> $OUT (free $(free_gb) GB)"
    nohup bash -c "for d in $DAYS; do bash '$0' _one \$d && bash '$0' _parse \$d || break; done; echo \"\$(date '+%m-%d %H:%M') ALL DONE\"" >> "$LOG" 2>&1 &
    echo "running in the background. Check: bash $0 status" ;;
  _one) one_day "$2" ;;
  _parse) parse_day "$2" ;;
  parse) shift; for d in "$@"; do parse_day "$d" | tee -a "$LOG" || break; done ;;
  status)
    grep -E 'start:|ok in|parsed in|FAILED|INCOMPLETE|STOP|skipped|ALL DONE' "$LOG" 2>/dev/null | tail -10
    echo "ready to download:"; ls -la "$OUT"/cme_*.parquet "$OUT"/glbx_*.pcap.zst 2>/dev/null | awk '{printf "  %s %.3f GB\n", $9, $5/1e9}'
    echo "free $(free_gb) GB"; pgrep -fa "pcap_filter --feed mdp3" | cut -c1-100 || echo "not running" ;;
  *) echo "usage: bash cme_filter.sh test YYYYMMDD | run YYYYMMDD ... | parse YYYYMMDD ... | status"; exit 1 ;;
esac
