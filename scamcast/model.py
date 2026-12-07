"""ScamCast: anticipation model for Korean voice-phishing techniques.

A technique is described by parts in six dimensions:
  pretext, channel, tool, control, money, target
Each candidate prediction says: "an official alert containing ALL of these
parts will be published within the horizon".

Four generators propose candidates (all written as generic mechanisms):
  event        – a public event creates a new lure (payouts, breaches, outages,
                 asset booms)
  substitution – a countermeasure hardens a control point, so crime moves to
                 the bypass routes for that point
  import       – a technique documented abroad has not reached Korea yet
  recombination– two parts that are each active, but never seen together

Scoring: prior per generator (learned from resolved past predictions) times
likelihood ratios for each signal, combined across generators by noisy-OR.
Priority = probability x harm weight.
"""
from __future__ import annotations

import csv
import datetime as dt
import math
import os
from collections import Counter, defaultdict
from dataclasses import dataclass, field

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
D = dt.date.fromisoformat

HORIZON_DAYS = 180

# Generic mechanism tables (written from fraud economics, not from outcomes)
EVENT_MAP = {
    "payout": [("pretext:payout",)],
    "incident": [("pretext:incident_compensation",)],
    "outage": [("pretext:system_outage",)],
}
ASSET_MAP = {
    "gold": [("money:gold",)],
    "stocks": [("pretext:investment", "target:investors")],
    "crypto": [("money:crypto",)],
}
# When a control point is hardened, crime moves to routes that avoid it.
BYPASS = {
    "sms_channel": ["channel:call", "channel:messenger", "channel:email"],
    "phone_identity": ["control:victim_calls", "channel:messenger", "channel:email",
                       "tool:esim_swap", "tool:account_takeover"],
    "bank_rails": ["money:cash_handoff", "money:crypto", "money:gold", "money:gift_card",
                   "money:crypto_atm", "money:virtual_account"],
    "app_install": ["tool:remote_app", "tool:fake_site", "tool:account_takeover", "tool:qr_code"],
}
EVENT_VALID_DAYS = 120
SUBST_VALID_DAYS = 365
RECOMB_DIM_PAIRS = {("pretext", "target"), ("money", "target"), ("tool", "target"),
                    ("pretext", "money"), ("control", "target"), ("pretext", "tool")}

PRIOR0 = {"event": 0.45, "substitution": 0.20, "import": 0.10, "recombination": 0.06}
PSEUDO = 6.0  # strength of the starting prior when learning


def harm_weight(parts) -> float:
    w = 1.0
    for p in parts:
        dim, val = p.split(":", 1)
        if dim in ("money", "control"):
            w = max(w, 1.3)
        if p in ("tool:deepfake", "tool:remote_app"):
            w = max(w, 1.2)
        if val in ("elderly", "elderly_women", "youth"):
            w = max(w, 1.1)
    return w


def logit(p):
    p = min(max(p, 1e-4), 1 - 1e-4)
    return math.log(p / (1 - p))


def sigmoid(x):
    return 1 / (1 + math.exp(-x))


def fresh_lr(days: int) -> float:
    if days < 45:
        return 1.8
    if days < 120:
        return 1.3
    if days < 240:
        return 1.0
    return 0.7


# ---------------------------------------------------------------- data
def _rows(name):
    with open(os.path.join(DATA, name), newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_data():
    alerts = []
    for r in _rows("alerts.csv"):
        r["date"] = D(r["date"])
        r["parts"] = frozenset(p.strip() for p in r["parts"].split("|") if p.strip())
        r["seed"] = r["org"] == "baseline"
        alerts.append(r)
    alerts.sort(key=lambda r: (r["date"], r["id"]))
    events = []
    for r in _rows("context_events.csv"):
        r["known_from"] = D(r["known_from"])
        r["big"] = r["big"] == "1"
        events.append(r)
    cms = []
    for r in _rows("countermeasures.csv"):
        r["date"] = D(r["date"])
        r["points"] = [p for p in r["control_points"].split("|") if p]
        cms.append(r)
    foreign = []
    for r in _rows("foreign_techniques.csv"):
        r["first_seen_abroad"] = D(r["first_seen_abroad"])
        foreign.append(r)
    return alerts, events, cms, foreign


# ---------------------------------------------------------------- candidates
@dataclass
class Proposal:
    rule: str
    key: frozenset
    trigger: str
    lrs: list
    why: str


@dataclass
class Candidate:
    key: frozenset
    proposals: list = field(default_factory=list)
    p: float = 0.0
    priority: float = 0.0

    @property
    def rules(self):
        return sorted({pr.rule for pr in self.proposals})


def seen_parts(alerts, cutoff):
    return {p for a in alerts if a["date"] < cutoff for p in a["parts"]}


def generate(cutoff, alerts, events, cms, foreign):
    """All proposals using only information available before `cutoff`."""
    past = [a for a in alerts if a["date"] < cutoff]
    seen = {p for a in past for p in a["parts"]}
    foreign_known = {f["part"]: f for f in foreign if f["first_seen_abroad"] < cutoff}
    available = seen | set(foreign_known)
    out = []

    # 1. event -> new lure
    for e in events:
        age = (cutoff - e["known_from"]).days
        if age < 0 or age > EVENT_VALID_DAYS:
            continue
        reqs = EVENT_MAP.get(e["class"], []) + ASSET_MAP.get(e["asset"] or "", [])
        for req in reqs:
            lrs = [fresh_lr(age)] + ([1.5] if e["big"] else [])
            out.append(Proposal("event", frozenset(req), e["id"], lrs,
                                f"{e['detail']} ({e['known_from']})"))

    # 2. countermeasure -> displacement to bypass routes
    bypass_hits = defaultdict(list)
    for c in cms:
        age = (cutoff - c["date"]).days
        if age < 0 or age > SUBST_VALID_DAYS:
            continue
        for point in c["points"]:
            for part in BYPASS.get(point, []):
                if part in available:
                    bypass_hits[part].append((c, point, age))
    for part, hits in bypass_hits.items():
        newest = min(h[2] for h in hits)
        lrs = [fresh_lr(newest), 1.3 ** (len({h[0]['id'] for h in hits}) - 1)]
        if part not in seen:
            lrs.append(1.2)  # a bypass not yet used in Korea is where the new move would be
        trig = ",".join(sorted({h[0]["id"] for h in hits}))
        why = "; ".join(sorted({f"{h[0]['id']} hardens {h[1]}" for h in hits}))
        out.append(Proposal("substitution", frozenset([part]), trig, lrs, why))

    # 3. import from abroad
    for part, f in foreign_known.items():
        if part in seen:
            continue
        months = (cutoff - f["first_seen_abroad"]).days / 30.4
        lr = 1.4 if months < 12 else (1.0 if months < 36 else 0.6)
        out.append(Proposal("import", frozenset([part]), f["id"], [lr],
                            f"documented abroad since {f['first_seen_abroad']:%Y-%m}: {f['note']}"))

    # 4. recombination of active parts never seen together
    recent = [a for a in past if (cutoff - a["date"]).days <= 730]
    cnt = Counter(p for a in recent for p in a["parts"])
    together = set()
    for a in past:
        ps = sorted(a["parts"])
        for i in range(len(ps)):
            for j in range(i + 1, len(ps)):
                together.add(frozenset((ps[i], ps[j])))
    scored = []
    parts = [p for p in cnt if not p.endswith(":general")]
    for i in range(len(parts)):
        for j in range(i + 1, len(parts)):
            a, b = parts[i], parts[j]
            da, db = a.split(":")[0], b.split(":")[0]
            if (da, db) not in RECOMB_DIM_PAIRS and (db, da) not in RECOMB_DIM_PAIRS:
                continue
            k = frozenset((a, b))
            if k in together:
                continue
            scored.append((math.sqrt(cnt[a] * cnt[b]), k))
    if scored:
        top = max(s for s, _ in scored)
        for s, k in sorted(scored, key=lambda x: -x[0])[:15]:
            out.append(Proposal("recombination", k, "pair", [0.6 + 2.4 * s / top],
                                "both parts active recently, never reported together"))
    return out


def score(proposals, priors):
    cands = {}
    for pr in proposals:
        c = cands.setdefault(pr.key, Candidate(pr.key))
        c.proposals.append(pr)
    for c in cands.values():
        miss = 1.0
        for pr in c.proposals:
            x = logit(priors[pr.rule]) + sum(math.log(l) for l in pr.lrs)
            miss *= 1 - sigmoid(x)
        c.p = min(0.97, 1 - miss)
        c.priority = c.p * harm_weight(c.key)
    return sorted(cands.values(), key=lambda c: -c.priority)


def outcome(key, start, alerts, horizon=HORIZON_DAYS):
    end = start + dt.timedelta(days=horizon)
    for a in alerts:
        if a["seed"]:
            continue
        if start <= a["date"] < end and key <= a["parts"]:
            return a
    return None


class Learner:
    """Learns each generator's hit rate from predictions whose window has closed."""

    def __init__(self):
        # (rule, key, trigger, bucket) -> issue date. A standing prediction is
        # re-issued once per horizon, so slow hazards (imports) are learned as a
        # per-window rate instead of being judged only on their first window.
        self.issued = {}

    def record(self, cutoff, proposals):
        bucket = cutoff.toordinal() // HORIZON_DAYS
        for pr in proposals:
            self.issued.setdefault((pr.rule, pr.key, pr.trigger, bucket), cutoff)

    def priors(self, cutoff, alerts, horizon=HORIZON_DAYS):
        hits, n = Counter(), Counter()
        for (rule, key, _, _), t0 in self.issued.items():
            if t0 + dt.timedelta(days=horizon) <= cutoff:
                n[rule] += 1
                hits[rule] += outcome(key, t0, alerts, horizon) is not None
        return {r: (PRIOR0[r] * PSEUDO + hits[r]) / (PSEUDO + n[r]) for r in PRIOR0}, hits, n


def forecast(cutoff, alerts, events, cms, foreign, learner=None, disabled=()):
    props = [p for p in generate(cutoff, alerts, events, cms, foreign) if p.rule not in disabled]
    priors = learner.priors(cutoff, alerts)[0] if learner else dict(PRIOR0)
    ranked = score(props, priors)
    if learner:
        learner.record(cutoff, props)
    return ranked, priors


def momentum(cutoff, alerts, k=10):
    cnt = Counter(p for a in alerts if 0 < (cutoff - a["date"]).days <= 365
                  for p in a["parts"])
    return [frozenset([p]) for p, _ in cnt.most_common(k)]
