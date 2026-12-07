"""Freeze a forward forecast so it can be scored later against new official alerts.

Run once:  python3 scamcast/forecast.py
Writes output/forecast_<date>.json and a .sha256 file next to it.
Do not edit the JSON after freezing; check.py verifies the hash.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scamcast.backtest import FIRST, months  # noqa: E402
from scamcast.calibrate import Calibrator  # noqa: E402
from scamcast.model import Learner, forecast, load_data, momentum, seen_parts  # noqa: E402

# Set ISSUED/WINDOW_END to the new dates before freezing the next forecast.
ISSUED = dt.date(2026, 12, 8)          # model sees alerts dated before this day
WINDOW_END = dt.date(2027, 6, 30)
DISABLED = ("recombination",)          # dropped after the backtest; see README
TOP_K = 10
LEARN_BYPASS = True   # from v3 on: substitution routes come from the learned bypass table
VERSION = "v3-learned-bypass"

# Defensive, warning-level wording only. No scripts, no step-by-step methods.
WARN = {
    "money:gold": "Being asked to buy gold, or to sell gold to a buyer who pays from someone else's account.",
    "money:gift_card": "Being asked to buy gift cards, or to lend a bank card 'to build purchase history'.",
    "money:crypto_atm": "Being told to pay through a crypto kiosk/ATM.",
    "money:crypto": "Any 'official' who asks you to move savings into crypto.",
    "money:cash_handoff": "Anyone sent to collect cash from you in person.",
    "money:virtual_account": "Being asked to pay into a virtual account in a different name from the lender/seller.",
    "control:victim_calls": "A message or caller who gives you a number to call 'to confirm'. Use the official number you look up yourself.",
    "control:self_confinement": "Being told to stay alone in a motel/office and tell no one.",
    "tool:esim_swap": "Unexpected SIM/eSIM change notices, or loss of mobile signal followed by account alerts.",
    "tool:account_takeover": "Messages from a friend's account asking for codes, money or a link click.",
    "tool:qr_code": "QR codes in letters, parking notices or texts that lead to login or payment pages.",
    "tool:remote_app": "Anyone asking you to install an app so they can 'help' on your phone.",
    "tool:fake_site": "Links in texts asking for ID photos, card numbers or passwords.",
    "channel:email": "Emails about debts, compensation or refunds that ask for a reply, coin or a click.",
    "channel:messenger": "Contact moved from a phone call to a messenger app 'for security'.",
    "channel:call": "Unsolicited calls claiming to be a bank, card company or agency.",
    "pretext:incident_compensation": "'Compensation' or 'special loan' offers that mention a data leak or outage.",
    "pretext:payout": "Texts about a government or bank payout with a link. Official payout texts carry no links.",
    "pretext:system_outage": "'Temporary' apps or verification pages during a service outage.",
    "pretext:investment": "Investment rooms or 'experts' promising guaranteed returns.",
    "pretext:recovery": "Someone offering to recover money you already lost, for a fee.",
    "pretext:utility": "Threats to cut gas/electricity unless you pay now.",
    "pretext:tech_support": "Pop-ups or calls saying your phone or PC is infected.",
    "pretext:romance": "Online partners who steer the conversation to investing.",
    "pretext:charity_disaster": "Donation appeals after a disaster that use personal accounts.",
    "pretext:visa_immigration": "Calls to foreign residents claiming a visa problem that needs payment.",
}


def build():
    alerts, events, cms, foreign = load_data()
    learner, cal = Learner(), Calibrator()
    for c in months(FIRST, ISSUED - dt.timedelta(days=1)):
        r, _ = forecast(c, alerts, events, cms, foreign, learner, DISABLED, LEARN_BYPASS)
        cal.record(c, r)
    ranked, priors = forecast(ISSUED, alerts, events, cms, foreign, learner, DISABLED, LEARN_BYPASS)
    cal.fit(ISSUED, alerts)
    seen = seen_parts(alerts, ISSUED)
    items = []
    for i, x in enumerate(ranked[:TOP_K], 1):
        items.append({
            "rank": i,
            "requires_parts": sorted(x.key),
            "probability": round(cal.apply(x.p), 3),
            "probability_raw": round(x.p, 3),
            "new_to_korea": not x.key <= seen,
            "rules": x.rules,
            "why": [p.why for p in x.proposals],
            "warning": " ".join(WARN.get(p, "") for p in sorted(x.key)).strip(),
        })
    recurring = [sorted(k) for k in momentum(ISSUED, alerts, TOP_K)]
    return {
        "issued": str(ISSUED),
        "data_through": str(max(a["date"] for a in alerts)),
        "window": [str(ISSUED), str(WINDOW_END)],
        "hit_rule": "an official alert (FSS/FSC/Police/KISA/MSIT) dated inside the window whose parts include ALL requires_parts",
        "disabled_rules": list(DISABLED),
        "version": VERSION,
        "calibration": {"a": round(cal.a, 3), "b": round(cal.b, 3), "fitted_on": cal.n_fit},
        "priors_used": {k: round(v, 3) for k, v in priors.items()},
        "anticipation_list": items,
        "recurring_list_momentum": recurring,
    }


if __name__ == "__main__":
    out = build()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(root, "output", f"forecast_{out['issued']}_{VERSION}.json")
    if os.path.exists(path):
        sys.exit(f"{path} already exists - a frozen forecast is never overwritten.")
    blob = json.dumps(out, indent=1, ensure_ascii=False).encode("utf-8")
    with open(path, "wb") as f:
        f.write(blob)
    with open(path + ".sha256", "w") as f:
        f.write(hashlib.sha256(blob).hexdigest() + "\n")
    for it in out["anticipation_list"]:
        print(it["rank"], it["requires_parts"], it["probability"], it["rules"], "NEW" if it["new_to_korea"] else "")
    print("recurring:", out["recurring_list_momentum"])
