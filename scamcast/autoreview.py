"""Hybrid review: accept clear-cut alerts automatically, hold the rest for a person.

  python3 scamcast/autoreview.py            # decide on all pending inbox items
  python3 scamcast/autoreview.py --dry-run  # show decisions, change nothing

An item is ACCEPTED automatically only if ALL of these hold:
  1. it is not a duplicate of an alert already in data/alerts.csv
  2. its strong parts include at least one pretext or money part (what the scam is)
  3. every part is already known: nothing would count as a NEW technique
  4. it does not announce itself as new (신종 / 새로운 수법 / 변종 in title or text)
  5. it is not a round-up (more than MAX_PARTS strong parts usually means a
     seasonal warning listing many old scams; a person should pick the parts)
Otherwise it stays pending and is listed in output/review_needed.md.

Auto-accepted rows are marked "AUTO" in the note column so the site and the
scores can always separate machine labels from human ones. Every decision,
with its reasons, is appended to data/review_log.jsonl.

Labelling is blind: this script never reads the forecast files.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scamcast.lexicon import suggest, title_key  # noqa: E402
from scamcast import review  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = os.path.join(ROOT, "data", "review_log.jsonl")
NEEDED = os.path.join(ROOT, "output", "review_needed.md")
MAX_PARTS = 6
NEW_WORDS = ("신종", "새로운 수법", "변종", "처음 확인", "새로운 유형")
# Words that appear in almost every alert's advice section; only trust them from the title.
TITLE_ONLY = {"channel:sms", "channel:call", "tool:fake_site", "money:transfer"}
CORE_DIMS = ("pretext:", "money:")
SPECIFIC = ("money:", "control:", "target:", "tool:")
NEAR_DAYS = 7   # an existing alert this close in time sharing a lure/money part may be the same alert


def decide(item, known, done_titles, recent=()):
    """Return (decision, parts, reasons). decision is 'accept' or 'hold'."""
    reasons = []
    title_parts = set(suggest(item["title"]))
    parts = {p for p in item["strong_parts"] if p not in TITLE_ONLY or p in title_parts}
    # money/control/target/tool keywords are specific enough that one mention counts
    parts |= {p for p in item.get("evidence", {}) if p.startswith(SPECIFIC) and p not in TITLE_ONLY}
    if not any(p.startswith("target:") for p in parts):
        parts.add("target:general")

    if title_key(item["title"]) in done_titles:
        return "duplicate", sorted(parts), ["same title already in alerts.csv"]
    core = {p for p in parts if p.startswith(CORE_DIMS)}
    if item.get("date"):
        d = dt.date.fromisoformat(item["date"])
        near = [r for r in recent if abs((r["date"] - d).days) <= NEAR_DAYS and core & r["parts"]]
        if near:
            reasons.append("possible duplicate of " + ", ".join(r["id"] for r in near))
    if not core:
        reasons.append("no clear lure or money part - a person should label it")
    new = sorted(p for p in parts if p not in known)
    if new:
        reasons.append(f"would add new part(s) {new} - possible new technique")
    # "신종피싱" is a legal category name (신종 phishing = non-voice phishing) that appears in
    # standard boilerplate, so it does not mean "new technique".
    text = (item["title"] + " " + " ".join(item.get("novelty_lines", []))).replace("신종피싱", "")
    flagged = [w for w in NEW_WORDS if w in text]
    if flagged:
        reasons.append(f"alert calls itself new ({', '.join(flagged)})")
    if len(parts) > MAX_PARTS:
        reasons.append(f"{len(parts)} parts - looks like a round-up of several scams")
    if not item.get("date"):
        reasons.append("no publication date found")
    return ("hold" if reasons else "accept"), sorted(parts), reasons or ["all auto-accept rules passed"]


CM_NEAR_DAYS = 30


def decide_countermeasure(item, recent_cms):
    """Crackdowns change the model a lot, so only the clearest ones are automatic:
    exactly one control point named in the title, a date, and no recorded crackdown
    on the same point within 30 days."""
    reasons = []
    title_pts = item.get("title_points", [])
    pts = sorted(set(item.get("suggested_points", [])) | set(title_pts))
    if len(title_pts) != 1:
        reasons.append(f"title names {len(title_pts)} control points - a person should decide which route it blocks")
    if not item.get("date"):
        reasons.append("no publication date found")
    else:
        d = dt.date.fromisoformat(item["date"])
        near = [c["id"] for c in recent_cms
                if abs((c["date"] - d).days) <= CM_NEAR_DAYS and set(pts) & c["points"]]
        if near:
            reasons.append("possible duplicate of " + ", ".join(near))
    return ("hold" if reasons else "accept"), (title_pts if not reasons else pts), reasons or ["clear single control point"]


def append_alert(item, parts, row_id):
    with open(review.ALERTS, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow([row_id, item["date"], item["org"], item["title"], "|".join(parts),
                                item["url"], f"AUTO ingested {item['source']}"])


def run(dry_run=False, log=print):
    items = review.load_inbox()
    known = review.known_parts()
    with open(review.ALERTS, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    done_titles = {title_key(r["title"]) for r in rows}
    recent = [{"id": r["id"], "date": dt.date.fromisoformat(r["date"]), "parts": set(r["parts"].split("|"))}
              for r in rows]
    with open(review.CMS, encoding="utf-8") as f:
        recent_cms = [{"id": r["id"], "date": dt.date.fromisoformat(r["date"]),
                       "points": set(r["control_points"].split("|"))} for r in csv.DictReader(f)]
    held, accepted, dups, decisions = [], [], [], []
    for it in items:
        if it["status"] != "pending":
            continue
        if it.get("kind") == "countermeasure":
            decision, parts, reasons = decide_countermeasure(it, recent_cms)
            rec = {"time": dt.datetime.now().isoformat(timespec="seconds"), "uid": it["uid"], "kind": "countermeasure",
                   "title": it["title"], "decision": decision, "points": parts, "reasons": reasons}
            if decision == "accept" and not dry_run:
                cid = review.append_countermeasure(it["date"], parts, it["title"], it["url"],
                                                   f"AUTO ingested {it['source']}")
                it["status"], it["accepted_as"], it["reviewer"] = "accepted", cid, "auto"
                rec["accepted_as"] = cid
                recent_cms.append({"id": cid, "date": dt.date.fromisoformat(it["date"]), "points": set(parts)})
                accepted.append(rec)
            elif decision == "hold":
                held.append((it, rec))
            decisions.append(rec)
            log(f"{decision.upper():9} CRACKDOWN {it['date']} {it['title'][:55]}\n          points={parts}\n          why: {'; '.join(reasons)}")
            continue
        decision, parts, reasons = decide(it, known, done_titles, recent)
        rec = {"time": dt.datetime.now().isoformat(timespec="seconds"), "uid": it["uid"],
               "title": it["title"], "decision": decision, "parts": parts, "reasons": reasons}
        if decision == "accept" and not dry_run:
            rid = review.next_id()
            append_alert(it, parts, rid)
            it["status"], it["accepted_as"], it["reviewer"] = "accepted", rid, "auto"
            rec["accepted_as"] = rid
            done_titles.add(title_key(it["title"]))
            recent.append({"id": rid, "date": dt.date.fromisoformat(it["date"]), "parts": set(parts)})
            accepted.append(rec)
        elif decision == "duplicate" and not dry_run:
            it["status"], it["reason"] = "duplicate", "auto: " + reasons[0]
            dups.append(rec)
        elif decision == "hold":
            held.append((it, rec))
        decisions.append(rec)
        log(f"{decision.upper():9} {it['date']} {it['title'][:60]}\n          parts={parts}\n          why: {'; '.join(reasons)}")
    if dry_run:
        return decisions
    review.save_inbox(items)
    with open(LOG, "a", encoding="utf-8") as f:
        for rec in decisions:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    write_needed([h for h, _ in held], [r for _, r in held])
    log(f"\nAuto-accepted {len(accepted)}, duplicates {len(dups)}, held for a person {len(held)}.")
    return decisions


def write_needed(items, recs):
    os.makedirs(os.path.dirname(NEEDED), exist_ok=True)
    if not items:
        if os.path.exists(NEEDED):
            os.remove(NEEDED)
        return
    lines = ["## Alerts waiting for a human decision", "",
             "Run locally: `git pull`, then `python3 scamcast/review.py list`, accept/reject, "
             "`./update.sh site`, commit and push.", ""]
    for it, rec in zip(items, recs):
        crack = rec.get("kind") == "countermeasure"
        sugg = rec["points"] if crack else rec["parts"]
        lines += [f"- [ ] {'**CRACKDOWN** ' if crack else ''}**{it['date']} [{it['org']}]** [{it['title']}]({it['url']})",
                  f"  - suggested {'control points' if crack else 'parts'}: `{' '.join(sugg)}`",
                  f"  - held because: {'; '.join(rec['reasons'])}"]
        for l in it.get("novelty_lines", [])[:2]:
            lines.append(f"  - > {l[:200]}")
    with open(NEEDED, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    run(a.dry_run)
