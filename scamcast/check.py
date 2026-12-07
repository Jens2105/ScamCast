"""Score a frozen forecast against official alerts added since it was issued.

1. Add each new official alert as a row in data/alerts.csv
   (date, org, title, parts, url). Use the existing part names where they fit;
   add a new part name only if nothing fits.
2. python3 scamcast/check.py output/forecast_2026-12-08.json
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import statistics as st
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scamcast.model import load_data  # noqa: E402

OFFICIAL = ("FSS", "FSC", "Police", "KISA", "MSIT", "Gov")


def main(path, today=None):
    blob = open(path, "rb").read()
    want = open(path + ".sha256").read().strip()
    if hashlib.sha256(blob).hexdigest() != want:
        sys.exit("Hash mismatch: the forecast file was changed after freezing. Result would be invalid.")
    fc = json.loads(blob)
    start, end = (dt.date.fromisoformat(x) for x in fc["window"])
    today = today or dt.date.today()
    alerts, *_ = load_data()
    new = [a for a in alerts if start <= a["date"] <= end and not a["seed"]
           and any(a["org"].startswith(o) or o in a["org"] for o in OFFICIAL)]
    closed = today > end
    print(f"Forecast issued {fc['issued']}, window {start}..{end} "
          f"({'CLOSED' if closed else f'open, {(end - today).days} days left'})")
    print(f"Official alerts in window so far: {len(new)}\n")

    rows, brier = [], []
    for it in fc["anticipation_list"]:
        req = set(it["requires_parts"])
        hit = next((a for a in new if req <= a["parts"]), None)
        rows.append((it, hit))
        if closed:
            brier.append((it["probability"] - (1 if hit else 0)) ** 2)
        status = f"HIT  {hit['date']} {hit['id']} {hit['title']}" if hit else ("MISS" if closed else "pending")
        print(f"#{it['rank']:>2} p={it['probability']:.2f} {'+'.join(sorted(req)):<40} {status}")

    hits = sum(1 for _, h in rows if h)
    print(f"\nHits so far: {hits}/{len(rows)}")
    rec = fc["recurring_list_momentum"]
    rec_hits = sum(1 for r in rec if any(set(r) <= a["parts"] for a in new))
    print(f"Recurring (momentum) list hits: {rec_hits}/{len(rec)}")

    known = {p for a in alerts if a["date"] < start for p in a["parts"]}
    novel = sorted({p for a in new for p in a["parts"] if p not in known})
    listed = {p for it, _ in rows for p in it["requires_parts"]}
    print(f"New-to-Korea parts in official alerts this window: {novel or 'none yet'}")
    if novel:
        caught = [p for p in novel if p in listed]
        print(f"  anticipated: {caught or 'none'}   missed: {[p for p in novel if p not in listed] or 'none'}")
    if closed:
        print(f"Brier score: {st.mean(brier):.3f}  (always-say-{hits/len(rows):.2f} would score "
              f"{st.mean(((hits/len(rows)) - (1 if h else 0)) ** 2 for _, h in rows):.3f})")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "output/forecast_2026-12-08.json")
