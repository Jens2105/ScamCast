"""Calibration layer: make "p = 0.8" mean "happens about 8 times in 10".

Method: Platt scaling on the raw score,  p_cal = sigmoid(a + b * logit(p_raw)),
fitted ONLY on past predictions whose outcome window has fully closed.
Each standing prediction counts once per horizon window (same rule as the
Learner), so a candidate repeated every month is not counted six times.

With little data the fit is pulled toward "no change" (a=0, b=1) by an L2
penalty, so the calibrator only moves probabilities once evidence builds up.
"""
from __future__ import annotations

import datetime as dt
import math

from scamcast.model import HORIZON_DAYS, logit, outcome, sigmoid

PENALTY = 4.0      # strength of the pull toward identity (a=0, b=1)
MIN_POINTS = 20    # below this, return identity


class Calibrator:
    def __init__(self):
        self.a, self.b = 0.0, 1.0
        self.issued = {}   # (key, bucket) -> (issue date, raw p)
        self.n_fit = 0

    def record(self, cutoff, ranked):
        bucket = cutoff.toordinal() // HORIZON_DAYS
        for c in ranked:
            self.issued.setdefault((c.key, bucket), (cutoff, c.p))

    def resolved(self, cutoff, alerts):
        pts = []
        for (key, _), (t0, p) in self.issued.items():
            if t0 + dt.timedelta(days=HORIZON_DAYS) <= cutoff:
                pts.append((logit(p), 1.0 if outcome(key, t0, alerts) else 0.0))
        return pts

    def fit(self, cutoff, alerts):
        pts = self.resolved(cutoff, alerts)
        self.n_fit = len(pts)
        if len(pts) < MIN_POINTS:
            self.a, self.b = 0.0, 1.0
            return
        a, b = self.a, self.b
        for _ in range(50):  # Newton steps on penalised log-likelihood
            ga = PENALTY * a
            gb = PENALTY * (b - 1)
            haa = hbb = PENALTY
            hab = 0.0
            for x, y in pts:
                q = sigmoid(a + b * x)
                r = q - y
                w = q * (1 - q)
                ga += r
                gb += r * x
                haa += w
                hab += w * x
                hbb += w * x * x
            det = haa * hbb - hab * hab
            da = (hbb * ga - hab * gb) / det
            db = (haa * gb - hab * ga) / det
            a, b = a - da, b - db
            if abs(da) + abs(db) < 1e-6:
                break
        self.a, self.b = a, b

    def apply(self, p):
        return sigmoid(self.a + self.b * logit(p))


def reliability(pairs, edges=(0, .1, .2, .3, .4, .5, .6, .7, .8, .9, 1.0001)):
    rows, ece, n = [], 0.0, len(pairs)
    for lo, hi in zip(edges, edges[1:]):
        b = [(p, y) for p, y in pairs if lo <= p < hi]
        if not b:
            continue
        mp = sum(p for p, _ in b) / len(b)
        hr = sum(y for _, y in b) / len(b)
        ece += len(b) / n * abs(mp - hr)
        rows.append({"bin": f"{lo:.1f}-{min(hi, 1):.1f}", "n": len(b),
                     "said": round(mp, 3), "happened": round(hr, 3)})
    return rows, round(ece, 4)


def brier(pairs):
    return round(sum((p - y) ** 2 for p, y in pairs) / len(pairs), 4)


def log_loss(pairs):
    return round(-sum(y * math.log(max(p, 1e-6)) + (1 - y) * math.log(max(1 - p, 1e-6))
                      for p, y in pairs) / len(pairs), 4)
