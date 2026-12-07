"""Out-of-sample calibration test.

At each monthly cutoff the calibrator is refitted on outcomes known by then,
then applied to that month's new predictions. We compare raw vs calibrated
probabilities on predictions whose window has closed. Each standing
prediction is counted once per 180-day window (no monthly double counting).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scamcast.backtest import DATA_END, FIRST, months  # noqa: E402
from scamcast.calibrate import Calibrator, brier, log_loss, reliability  # noqa: E402
from scamcast.model import HORIZON_DAYS, Learner, forecast, load_data, outcome  # noqa: E402

DISABLED = ("recombination",)


def run():
    alerts, events, cms, foreign = load_data()
    learner, cal = Learner(), Calibrator()
    raw, calib, seen, fits = [], [], set(), []
    for c in months(FIRST, DATA_END):
        ranked, _ = forecast(c, alerts, events, cms, foreign, learner, DISABLED)
        cal.fit(c, alerts)
        fits.append({"cutoff": str(c), "n": cal.n_fit, "a": round(cal.a, 3), "b": round(cal.b, 3)})
        bucket = c.toordinal() // HORIZON_DAYS
        if c + dt.timedelta(days=HORIZON_DAYS) <= DATA_END:
            for x in ranked:
                if (x.key, bucket) in seen:
                    continue
                seen.add((x.key, bucket))
                y = 1 if outcome(x.key, c, alerts) else 0
                raw.append((x.p, y))
                calib.append((cal.apply(x.p), y))
        cal.record(c, ranked)
    base = sum(y for _, y in raw) / len(raw)
    const = [(base, y) for _, y in raw]
    rr, re = reliability(raw)
    cr, ce = reliability(calib)
    return {
        "n_predictions": len(raw), "base_rate": round(base, 3),
        "raw": {"brier": brier(raw), "log_loss": log_loss(raw), "ece": re, "table": rr},
        "calibrated": {"brier": brier(calib), "log_loss": log_loss(calib), "ece": ce, "table": cr},
        "constant_rate": {"brier": brier(const), "log_loss": log_loss(const)},
        "fits": fits,
    }


if __name__ == "__main__":
    out = run()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "output", "calibration.json"), "w") as f:
        json.dump(out, f, indent=1)
    print("n", out["n_predictions"], "base rate", out["base_rate"])
    for k in ("raw", "calibrated", "constant_rate"):
        print(k, {m: out[k][m] for m in out[k] if m != "table"})
    for k in ("raw", "calibrated"):
        print(f"\n{k}: said -> happened")
        for r in out[k]["table"]:
            print(f"  {r['bin']}  n={r['n']:>3}  said {r['said']:.2f}  happened {r['happened']:.2f}")
    print("\nlast fit", out["fits"][-1])
