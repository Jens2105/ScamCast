"""Rolling-origin backtest.

Monthly cutoffs. At each cutoff the model sees only data dated before the
cutoff, issues a top-K watch-list, and is scored on official alerts published
in the next HORIZON_DAYS.

Metrics
  precision@K   share of the K items confirmed by an official alert in the window
                (only cutoffs whose whole window is observed)
  novel recall  share of parts that appeared in an official alert for the first
                time, which were on the watch-list in the 6 months before
  lead time     days between the first watch-list appearance and the alert
  Brier         calibration of every scored candidate (closed windows only)
"""
from __future__ import annotations

import datetime as dt
import json
import os
import random
import statistics as st
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scamcast.model import (HORIZON_DAYS, Learner, forecast, load_data, momentum,  # noqa: E402
                            outcome, seen_parts)

DATA_END = dt.date.today()   # windows that have closed by today are scored
FIRST = dt.date(2024, 2, 1)
K = 10


def months(start, end):
    d = start
    while d <= end:
        yield d
        d = (d.replace(day=1) + dt.timedelta(days=32)).replace(day=1)


def novel_parts(alerts):
    first = {}
    for a in alerts:
        for p in a["parts"]:
            first.setdefault(p, a)
    return {p: a for p, a in first.items() if not a["seed"] and a["date"] >= FIRST}


def run(disabled=(), k=K, verbose=False, learn=False):
    alerts, events, cms, foreign = load_data()
    learner = Learner()
    cutoffs = list(months(FIRST, DATA_END))
    lists, precision, brier = {}, [], []
    prec_new, prec_old, churn, prev = [], [], [], set()
    for c in cutoffs:
        ranked, priors = forecast(c, alerts, events, cms, foreign, learner, disabled, learn)
        lists[c] = ranked
        cur = {x.key for x in ranked[:k]}
        churn.append(len(cur - prev))
        prev = cur
        closed = c + dt.timedelta(days=HORIZON_DAYS) <= DATA_END
        if closed:
            top = ranked[:k]
            h = sum(outcome(x.key, c, alerts) is not None for x in top)
            precision.append(h / max(len(top), 1))
            seen = seen_parts(alerts, c)
            for x in top:
                y = outcome(x.key, c, alerts) is not None
                (prec_old if x.key <= seen else prec_new).append(y)
            for x in ranked:
                y = outcome(x.key, c, alerts) is not None
                brier.append((x.p, y))
    # novel-part recall and lead time
    nov = novel_parts(alerts)
    caught, leads = {}, []
    for part, a in nov.items():
        first_c = None
        for c in cutoffs:
            if not (0 < (a["date"] - c).days <= HORIZON_DAYS):
                continue
            if any(part in x.key and x.key <= a["parts"] for x in lists[c][:k]):
                first_c = c
                break
        if first_c:
            caught[part] = (a["id"], (a["date"] - first_c).days)
            leads.append((a["date"] - first_c).days)
    base_rate = sum(y for _, y in brier) / len(brier)
    res = {
        "cutoffs_scored": len(precision),
        "precision_at_k": round(st.mean(precision), 3),
        "precision_recurring_items": round(st.mean(prec_old), 3) if prec_old else None,
        "precision_new_items": round(st.mean(prec_new), 3) if prec_new else None,
        "share_new_items": round(len(prec_new) / (len(prec_new) + len(prec_old)), 3),
        "mean_new_items_per_month": round(st.mean(churn[1:]), 2),
        "novel_parts_total": len(nov),
        "novel_parts_caught": len(caught),
        "novel_recall": round(len(caught) / len(nov), 3),
        "median_lead_days": st.median(leads) if leads else None,
        "brier": round(st.mean((p - y) ** 2 for p, y in brier), 4),
        "brier_constant_rate": round(st.mean((base_rate - y) ** 2 for _, y in brier), 4),
        "candidates_scored": len(brier),
        "caught": caught,
        "missed": sorted(set(nov) - set(caught)),
        "final_priors": {r: round(v, 3) for r, v in priors.items()},
    }
    if verbose:
        res["calibration"] = calibration(brier)
        res["lists"] = {str(c): [(sorted(x.key), round(x.p, 3), x.rules) for x in lists[c][:k]]
                        for c in cutoffs}
    return res


def calibration(pairs, bins=(0, .1, .2, .3, .5, 1.01)):
    out = []
    for lo, hi in zip(bins, bins[1:]):
        b = [(p, y) for p, y in pairs if lo <= p < hi]
        if b:
            out.append({"bin": f"{lo:.1f}-{min(hi, 1):.1f}", "n": len(b),
                        "mean_p": round(st.mean(p for p, _ in b), 3),
                        "hit_rate": round(st.mean(y for _, y in b), 3)})
    return out


def baselines(k=K, runs=300, seed=7, churn=None):
    alerts, *_ , foreign = load_data()
    nov = novel_parts(alerts)
    cutoffs = list(months(FIRST, DATA_END))
    # momentum
    prec, caught = [], set()
    for c in cutoffs:
        top = momentum(c, alerts, k)
        if c + dt.timedelta(days=HORIZON_DAYS) <= DATA_END:
            prec.append(sum(outcome(x, c, alerts) is not None for x in top) / k)
        for part, a in nov.items():
            if 0 < (a["date"] - c).days <= HORIZON_DAYS and frozenset([part]) in top:
                caught.add(part)
    mom = {"precision_at_k": round(st.mean(prec), 3), "novel_recall": round(len(caught) / len(nov), 3)}
    # random: k single parts drawn from everything the model could have named
    rng = random.Random(seed)
    rp, rr = [], []
    for _ in range(runs):
        prec, caught = [], set()
        for c in cutoffs:
            vocab = sorted(seen_parts(alerts, c) | {f["part"] for f in foreign if f["first_seen_abroad"] < c})
            top = [frozenset([p]) for p in rng.sample(vocab, min(k, len(vocab)))]
            if c + dt.timedelta(days=HORIZON_DAYS) <= DATA_END:
                prec.append(sum(outcome(x, c, alerts) is not None for x in top) / k)
            for part, a in nov.items():
                if 0 < (a["date"] - c).days <= HORIZON_DAYS and frozenset([part]) in top:
                    caught.add(part)
        rp.append(st.mean(prec))
        rr.append(len(caught) / len(nov))
    rnd = {"precision_at_k": round(st.mean(rp), 3), "novel_recall": round(st.mean(rr), 3)}
    out = {"momentum": mom, "random_fresh_list_monthly": rnd}
    if churn is not None:
        # random list that changes only as fast as the model's list does
        rp, rr = [], []
        for _ in range(runs):
            prec, caught, top = [], set(), []
            for c in cutoffs:
                vocab = sorted(seen_parts(alerts, c) | {f["part"] for f in foreign if f["first_seen_abroad"] < c})
                n_new = k if not top else min(k, max(0, round(churn + rng.random() - 0.5)))
                keep = rng.sample(top, k - n_new) if top else []
                pool = [p for p in vocab if frozenset([p]) not in keep]
                top = keep + [frozenset([p]) for p in rng.sample(pool, min(n_new, len(pool)))]
                if c + dt.timedelta(days=HORIZON_DAYS) <= DATA_END:
                    prec.append(sum(outcome(x, c, alerts) is not None for x in top) / k)
                for part, a in nov.items():
                    if 0 < (a["date"] - c).days <= HORIZON_DAYS and frozenset([part]) in top:
                        caught.add(part)
            rp.append(st.mean(prec))
            rr.append(len(caught) / len(nov))
        out["random_same_churn_as_model"] = {"precision_at_k": round(st.mean(rp), 3),
                                             "novel_recall": round(st.mean(rr), 3)}
    return out


if __name__ == "__main__":
    m0 = run(verbose=True)
    out = {"model": m0, "baselines": baselines(churn=m0["mean_new_items_per_month"]),
           "ablation": {}, "model_k20": None}
    for rule in ("event", "substitution", "import", "recombination"):
        r = run(disabled=(rule,))
        out["ablation"]["without_" + rule] = {k: r[k] for k in
                                             ("precision_at_k", "novel_recall", "median_lead_days")}
    comp = {}
    for name, learn in (("hand_table", False), ("learned_table", True)):
        r = run(disabled=("recombination",), learn=learn)
        comp[name] = {k: r[k] for k in ("precision_at_k", "novel_recall", "novel_parts_caught", "brier")}
    out["bypass_comparison"] = comp
    r20 = run(k=20)
    out["model_k20"] = {k: r20[k] for k in ("precision_at_k", "novel_recall", "median_lead_days")}
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "output", "backtest.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False, default=str)
    m = out["model"]
    print(json.dumps({k: m[k] for k in m if k not in ("lists",)}, indent=1, ensure_ascii=False, default=str))
    print("baselines", out["baselines"])
    print("ablation", json.dumps(out["ablation"], indent=1))
    print("k20", out["model_k20"])
    print("bypass", out["bypass_comparison"])
