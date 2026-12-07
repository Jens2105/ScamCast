"""Review queue: confirm ingested alerts before they become ground truth.

  python3 scamcast/review.py list
  python3 scamcast/review.py show 3
  python3 scamcast/review.py accept 3                       # take the strong parts
  python3 scamcast/review.py accept 3 --parts pretext:loan money:gift_card target:low_credit
  python3 scamcast/review.py accept 3 --add tool:qr_code --drop channel:call
  python3 scamcast/review.py reject 3 --reason "not a technique alert"

Accepted rows are appended to data/alerts.csv with the next A-number.
Unknown part names are allowed (that is how new techniques enter), but the
tool asks you to confirm them so typos do not become "novel techniques".
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scamcast.ingest import INBOX  # noqa: E402
from scamcast.lexicon import control_points, is_alert, is_countermeasure, title_key  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALERTS = os.path.join(ROOT, "data", "alerts.csv")
CMS = os.path.join(ROOT, "data", "countermeasures.csv")
POINTS = {"sms_channel", "phone_identity", "bank_rails", "app_install"}
DIMS = {"pretext", "channel", "tool", "control", "money", "target"}


def load_inbox():
    if not os.path.exists(INBOX):
        return []
    with open(INBOX, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def save_inbox(items):
    with open(INBOX, "w", encoding="utf-8") as f:
        for it in items:
            f.write(json.dumps(it, ensure_ascii=False) + "\n")


def known_parts():
    with open(ALERTS, encoding="utf-8") as f:
        return {p for r in csv.DictReader(f) for p in r["parts"].split("|") if p}


def next_id():
    with open(ALERTS, encoding="utf-8") as f:
        nums = [int(m.group(1)) for r in csv.DictReader(f) if (m := re.fullmatch(r"A(\d+)", r["id"]))]
    return f"A{max(nums) + 1:02d}"


def next_cm_id():
    with open(CMS, encoding="utf-8") as f:
        nums = [int(m.group(1)) for r in csv.DictReader(f) if (m := re.fullmatch(r"C(\d+)", r["id"]))]
    return f"C{max(nums) + 1:02d}"


def append_countermeasure(date, points, title, url, note):
    """Append to countermeasures.csv; adds the 'note' column to the header the first time."""
    with open(CMS, encoding="utf-8") as f:
        text = f.read()
    header, rest = text.split("\n", 1)
    if not header.rstrip().endswith(",note"):
        with open(CMS, "w", encoding="utf-8") as f:
            f.write(header.rstrip() + ",note\n" + rest)
    row_id = next_cm_id()
    with open(CMS, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow([row_id, date, "|".join(sorted(points)), title, url, note])
    return row_id


def kind(it):
    return it.get("kind", "alert")


def pending(items):
    return [(i, it) for i, it in enumerate(items) if it["status"] == "pending"]


def main(argv=None, confirm=input):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    sub.add_parser("refilter", help="re-apply the current title filter and duplicate check to pending items")
    s = sub.add_parser("show"); s.add_argument("n", type=int)
    a = sub.add_parser("accept"); a.add_argument("n", type=int)
    a.add_argument("--parts", nargs="*"); a.add_argument("--add", nargs="*", default=[])
    a.add_argument("--points", nargs="*", help="for crackdowns: " + " ".join(sorted(POINTS)))
    a.add_argument("--drop", nargs="*", default=[]); a.add_argument("--date"); a.add_argument("--yes", action="store_true")
    r = sub.add_parser("reject"); r.add_argument("n", type=int); r.add_argument("--reason", default="")
    args = ap.parse_args(argv)

    items = load_inbox()
    if args.cmd == "refilter":
        with open(ALERTS, encoding="utf-8") as f:
            done = {title_key(r["title"]) for r in csv.DictReader(f)}
        done |= {title_key(it["title"]) for it in items if it["status"] == "accepted"}
        with open(CMS, encoding="utf-8") as f:
            done_cm = {title_key(r["detail"]) for r in csv.DictReader(f)}
        dropped = dup = revived = 0
        for it in items:
            # backfill: policy releases rejected before countermeasures were tracked
            if (it["status"] == "rejected" and it.get("reason", "").startswith("auto")
                    and kind(it) == "alert" and is_countermeasure(it["title"]) and not is_alert(it["title"])):
                it["status"], it["kind"] = "pending", "countermeasure"
                it["title_points"] = sorted(control_points(it["title"]))
                it["suggested_points"] = it["title_points"]
                it.pop("reason", None)
                revived += 1
            if it["status"] != "pending":
                continue
            if kind(it) == "countermeasure":
                if not is_countermeasure(it["title"]):
                    it["status"], it["reason"] = "rejected", "auto: not a countermeasure"
                    dropped += 1
                elif title_key(it["title"]) in done_cm:
                    it["status"], it["reason"] = "duplicate", "auto: countermeasure already recorded"
                    dup += 1
                else:
                    done_cm.add(title_key(it["title"]))
                continue
            if not is_alert(it["title"]):
                it["status"], it["reason"] = "rejected", "auto: not a scam-technique alert"
                dropped += 1
            elif title_key(it["title"]) in done:
                it["status"], it["reason"] = "duplicate", "auto: same title already queued/accepted"
                dup += 1
            else:
                done.add(title_key(it["title"]))
        save_inbox(items)
        extra = f", found {revived} earlier crackdown announcement(s)" if revived else ""
        print(f"Auto-rejected {dropped}, marked {dup} duplicate(s){extra}. {len(pending(items))} left to review.")
        return
    queue = pending(items)
    if args.cmd == "list":
        if not queue:
            print("Inbox empty.")
        for k, (_, it) in enumerate(queue):
            tag = "CRACKDOWN " if kind(it) == "countermeasure" else ""
            print(f"{k:>3}  {it['date']}  [{it['org']}]  {tag}{it['title']}")
        return
    if args.n >= len(queue):
        sys.exit(f"No pending item {args.n}.")
    idx, it = queue[args.n]
    if args.cmd == "show":
        print(json.dumps(it, ensure_ascii=False, indent=1))
        return
    if args.cmd == "reject":
        items[idx]["status"], items[idx]["reason"] = "rejected", args.reason
        save_inbox(items)
        print("Rejected.")
        return

    if kind(it) == "countermeasure":
        pts = set(args.points if args.points is not None else it.get("suggested_points", []))
        bad = sorted(pts - POINTS)
        if bad or not pts:
            sys.exit(f"Give --points from {sorted(POINTS)} (got {sorted(pts) or 'none'}).")
        date = args.date or it["date"]
        if not date:
            sys.exit("No date found; pass --date YYYY-MM-DD.")
        cid = append_countermeasure(date, pts, it["title"], it["url"], f"HUMAN ingested {it['source']}")
        items[idx]["status"], items[idx]["accepted_as"], items[idx]["reviewer"] = "accepted", cid, "human"
        save_inbox(items)
        print(f"Added crackdown {cid}: {date} {sorted(pts)}")
        return

    parts = set(args.parts if args.parts is not None else it["strong_parts"])
    parts |= set(args.add)
    parts -= set(args.drop)
    bad = [p for p in parts if ":" not in p or p.split(":", 1)[0] not in DIMS]
    if bad:
        sys.exit(f"Bad part names {bad}. Use one of {sorted(DIMS)} as prefix.")
    new = sorted(parts - known_parts())
    if new and not args.yes:
        ans = confirm(f"These parts have never been used before: {new}. "
                      "They will count as NEW techniques. Correct? [y/N] ")
        if ans.strip().lower() != "y":
            sys.exit("Aborted - nothing written.")
    date = args.date or it["date"]
    if not date:
        sys.exit("No date found on the list page; pass --date YYYY-MM-DD.")
    row_id = next_id()
    with open(ALERTS, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow([row_id, date, it["org"], it["title"], "|".join(sorted(parts)),
                                it["url"], f"HUMAN ingested {it['source']}"])
    items[idx]["status"], items[idx]["accepted_as"], items[idx]["reviewer"] = "accepted", row_id, "human"
    save_inbox(items)
    print(f"Added {row_id}: {date} {sorted(parts)}")


if __name__ == "__main__":
    main()
