#!/bin/bash
# cme_direct.sh - gentle, no-temp-capture CME parse: raw /db_pcaps -> Parquet, ES + NQ only, level 1.
#   mdp3_fast3 reads the raw .pcap.zst files itself and keeps only the ES and NQ SecurityIDs in memory
#   (ES is on channel 310, NQ on 318; no --port filter so both come through),
#   so NO filtered capture is ever written, and its CSV output goes through named pipes straight into Parquet:
#   zero temporary files. Only the final Parquet files are written to disk.
# Load limits (professor: don't overload the VM): 2 decompression readers, nice 19, idle I/O class, one day only.
# Safety: refuses to run unless /student_work/$USER is mounted and writable; stops if it has < 3 GB free.
# Usage: bash cme_direct.sh <YYYYMMDD>        (one day per run; run the next day only after "exported <day>")
set -u
d=${1:?usage: cme_direct.sh YYYYMMDD}
HERE="$(cd "$(dirname "$0")" && pwd)"; RAW=/db_pcaps/glbx_pcaps/$d
W=/student_work/$USER; OUT=$W/cme_out; LOG=$W/cme_direct.log
PY=python3; [ -x ~/letf_env/bin/python ] && PY=~/letf_env/bin/python
MIN_FREE_GB=3
log() { echo "$(date '+%m-%d %H:%M') $*" | tee -a "$LOG"; }

# --- refuse unless our own work space is really there (never fall back to the shared home disk) ---
mountpoint -q /student_work 2>/dev/null || [ "$(df -P /student_work | awk 'NR==2{print $6}')" = /student_work ] \
  || { echo "STOP: /student_work is not mounted - not running (would hit the shared / disk)"; exit 1; }
[ -d "$W" ] && [ -w "$W" ] || { echo "STOP: $W missing or not writable"; exit 1; }
mkdir -p "$OUT"
free_gb() { df -Pk "$W" | awk 'NR==2{printf "%.1f", $4/1048576}'; }
awk -v f="$(free_gb)" -v m=$MIN_FREE_GB 'BEGIN{exit !(f < m)}' && { log "$d STOP: only $(free_gb) GB free in $W"; exit 1; }
root_gb=$(df -Pk / | awk 'NR==2{printf "%.1f", $4/1048576}')
awk -v f="$root_gb" 'BEGIN{exit !(f < 5)}' && { log "$d STOP: shared / disk has only $root_gb GB free (need 5)"; exit 1; }
CAP_GB=3   # our own cap on cme_out (exported files must be deleted before more days run)
out_gb() { du -sk "$OUT" | awk '{printf "%.2f", $1/1048576}'; }
awk -v u="$(out_gb)" -v c=$CAP_GB 'BEGIN{exit !(u > c - 1)}' && { log "$d STOP: cme_out already $(out_gb) GB (cap $CAP_GB GB) - export and delete first"; exit 1; }
{ pgrep -u "$USER" -x mdp3_fast3 || pgrep -u "$USER" -x pcap_filter; } >/dev/null && { echo "STOP: a CME job is already running"; exit 1; }
[ -f "$OUT/cme_trades_$d.parquet" ] && { echo "$d already parsed"; exit 0; }
ls "$RAW"/*.pcap.zst >/dev/null 2>&1 || { echo "STOP: no raw files in $RAW"; exit 1; }

# --- contracts: the FRONT month for this date (ES/NQ roll to June on Mar 17, 2025; same rule as STUDY_METHODOLOGY.md) ---
SEC=$W/cme_secids.txt; [ -f "$SEC" ] || SEC=~/myproject/cme_secids.txt
sid() { grep -E "^$1=[0-9]+$" "$SEC" | head -1 | cut -d= -f2; }
if [ "$d" -lt 20250317 ]; then es=$(sid ESH5); nq=$(sid NQH5); m=H5; else es=$(sid ES); nq=$(sid NQ); m=M5; fi
[ -n "$es" ] && [ -n "$nq" ] || { echo "STOP: ES$m / NQ$m id missing in $SEC (es='$es' nq='$nq')"; exit 1; }
ids="ES=$es,NQ=$nq"
[ -x "$HERE/mdp3_fast3" ] || (cd "$HERE" && bash build.sh >/dev/null)

log "$d start (direct, ES+NQ, level 1, front month $m, $ids), free $(free_gb) GB"
t0=$(date +%s); b="$OUT/.p_$d"
# NO temp files: the parser writes its two CSV streams into named pipes (0 bytes on disk), and Python turns each
# stream into Parquet batch by batch while the parser runs. Only the final Parquet files ever touch the disk.
rm -f "$b"_trades.csv "$b"_bbo.csv; mkfifo "$b"_trades.csv "$b"_bbo.csv
nice -n 19 $PY - "$b" "$OUT" "$d" > "$OUT/.pyout_$d" 2>&1 <<'PYEOF' &
import sys, os, threading, pyarrow as pa, pyarrow.csv as pc, pyarrow.parquet as pq
b, out, d = sys.argv[1:]; ok = {}
def conv(src, dst):
    tmp = f"{out}/.{dst}{d}.parquet"; n = 0
    try:
        with open(b + src, "rb", buffering=0) as fh:      # pipe: wrap so pyarrow never tries to seek
            r = pc.open_csv(pa.PythonFile(fh, mode="r"), convert_options=pc.ConvertOptions(strings_can_be_null=False),
                            read_options=pc.ReadOptions(block_size=64 << 20))
            with pq.ParquetWriter(tmp, r.schema, compression="zstd", compression_level=9) as w:
                for batch in r: w.write_batch(batch); n += batch.num_rows
        os.replace(tmp, f"{out}/{dst}{d}.parquet"); ok[dst] = n
    except Exception as e:
        print(dst, "error", repr(e)[:200], flush=True)
        try: open(b + src, "rb").read()                  # drain so the parser never blocks
        except Exception: pass
ts = [threading.Thread(target=conv, args=a) for a in (("_trades.csv", "cme_trades_"), ("_bbo.csv", "cme_l1_"))]
[t.start() for t in ts]; [t.join() for t in ts]
import pyarrow.compute as C
if len(ok) == 2:
    v = C.value_counts(pq.read_table(f"{out}/cme_trades_{d}.parquet", columns=["symbol"])["symbol"]).to_pylist()
    c = {x["values"]: x["counts"] for x in v}; print("trades per symbol", c)
    if min(c.get("ES", 0), c.get("NQ", 0)) < 50000: print("SUSPECT: too few trades for a full day - wrong contract month?")
print("rows", ok); sys.exit(0 if len(ok) == 2 else 1)
PYEOF
pyp=$!
# watchdog: kill the parser if free space falls under the floor or cme_out passes the cap (checks every 15 s)
( while sleep 15; do { awk -v f="$(free_gb)" -v m=$MIN_FREE_GB 'BEGIN{exit !(f < m)}' || awk -v u="$(out_gb)" -v c=$CAP_GB 'BEGIN{exit !(u > c)}'; } && { pkill -u "$USER" -f "mdp3_fast3.*$d"; break; }; done ) & wd=$!
nice -n 19 ionice -c3 "$HERE/mdp3_fast3" --secids "$ids" --display-factor 0.01 --depth 1 --threads ${CME_THREADS:-8} \
    --out "$b" -- $(ls "$RAW"/*.pcap.zst | sort) 2> "$OUT/.perr_$d"
rc=$?; kill $wd 2>/dev/null; wait $pyp; prc=$?
if [ $rc -ne 0 ] || [ $prc -ne 0 ]; then
  log "$d FAILED (parser rc=$rc, parquet rc=$prc): $(tail -1 "$OUT/.perr_$d" | cut -c1-100) $(tail -1 "$OUT/.pyout_$d" | cut -c1-100)"
  pkill -u "$USER" -f "mdp3_fast3.*$d"; rm -f "$b"_* "$OUT/.perr_$d" "$OUT/.pyout_$d" "$OUT"/.cme_*_"$d".parquet "$OUT"/cme_*_"$d".parquet; exit 1
fi
grep -E 'trades per symbol|SUSPECT' "$OUT/.pyout_$d" | while read -r l; do log "$d $l"; done
bad=$(grep -c SUSPECT "$OUT/.pyout_$d")
rm -f "$b"_* "$OUT/.perr_$d" "$OUT/.pyout_$d"
log "$d done in $(( ($(date +%s) - t0) / 60 )) min: $(du -ch "$OUT"/cme_*_"$d".parquet | tail -1 | cut -f1); free $(free_gb) GB; footprint $(du -sh "$OUT" | cut -f1)"
[ "$bad" = 0 ]   # non-zero exit on a suspect day, so a batch stops instead of repeating the mistake
