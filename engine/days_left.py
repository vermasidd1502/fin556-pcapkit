#!/usr/bin/env python3
"""days_left.py - which trading days in a range are done / skipped / still missing, from overnight.py state files.
  python3 days_left.py --from 20250303 --to 20250430 ~/myproject/overnight_done.txt
Names and counts only (reads the state file, never data)."""
import argparse
import os
from datetime import datetime, timedelta

HOLIDAYS = {"20250217", "20250418"}                 # Presidents' Day, Good Friday 2025: exchanges closed

ap = argparse.ArgumentParser()
ap.add_argument("--from", dest="d0", default="20250203")
ap.add_argument("--to", dest="d1", default="20250430")
ap.add_argument("state", nargs="+")
a = ap.parse_args()
done, skip = set(), set()
for p in a.state:
    if os.path.exists(p):
        for line in open(p):
            w = line.split()
            if w and w[0] == "skip":
                skip.add(w[1])
            elif w and w[0].isdigit() and len(w[0]) == 8:
                done.add(w[0])
d, e, days = datetime.strptime(a.d0, "%Y%m%d"), datetime.strptime(a.d1, "%Y%m%d"), []
while d <= e:
    if d.weekday() < 5 and d.strftime("%Y%m%d") not in HOLIDAYS:
        days.append(d.strftime("%Y%m%d"))
    d += timedelta(days=1)
miss = [x for x in days if x not in done and x not in skip]
print(f"trading days {len(days)}: done {sum(x in done for x in days)}, skipped {sum(x in skip for x in days)}, missing {len(miss)}")
print("missing:", " ".join(miss) or "none - ALL DONE")
