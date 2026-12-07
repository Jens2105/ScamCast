# ScamCast

**[English](#english) · [한국어](#한국어)**

<a id="english"></a>
## English

> Scam-intelligence pipeline that turns Korean regulator and police alerts into structured fraud intelligence, plus a backtested forecast of emerging voice-phishing techniques.

**ScamCast** collects official voice-phishing and scam alerts from Korea's Financial Services Commission (FSC), Financial Supervisory Service (FSS) and National Police Agency. It breaks each alert into structured parts (lure, channel, tool, control, money flow, target) and forecasts which techniques are likely to appear next.

The forecast is backtested on 2024–2026 alerts. It is calibrated, so its probabilities mean what they say. It is also frozen with a timestamp, so it can be scored against future official reports. In the backtest, 6 of 26 new techniques were on the watch-list before their first official alert, about twice a fair random baseline.

Built for fraud and threat-intelligence teams who want lead time instead of reacting after the first wave of victims.

<a id="한국어"></a>
## 한국어

> 금융당국과 경찰의 공식 경보를 구조화된 사기 인텔리전스로 바꾸고, 새로 등장할 보이스피싱 수법을 예측하는 파이프라인입니다. 예측은 과거 데이터로 검증했습니다.

**ScamCast**는 금융위원회, 금융감독원, 경찰청이 발표하는 보이스피싱·사기 관련 공식 경보를 수집합니다. 각 경보를 미끼, 접근 경로, 도구, 피해자 통제 방식, 자금 흐름, 대상이라는 요소로 나누고, 다음에 나타날 가능성이 높은 수법을 예측합니다.

예측 모델은 2024~2026년 경보로 백테스트했습니다. 확률은 실제 발생 빈도에 맞게 보정되어 있습니다. 예측 결과는 발표 시점에 고정하므로, 이후 나오는 공식 발표와 비교해 채점할 수 있습니다. 백테스트에서는 새로운 수법 26개 중 6개를 첫 공식 경보 이전에 감시 목록에 올렸으며, 이는 무작위 기준선의 약 2배입니다.

피해가 퍼진 뒤에 대응하는 대신 미리 준비할 시간이 필요한 금융회사·통신사의 이상거래 탐지(FDS) 및 위협 인텔리전스 팀을 위해 만들었습니다.

---

## How it works

Every scam technique is broken into parts across six dimensions:

| Dimension | Example values |
|---|---|
| `pretext` | institution, loan, payout, incident_compensation |
| `channel` | sms, call, messenger, email |
| `tool` | remote_app, malicious_app, deepfake, esim_swap |
| `control` | self_confinement, victim_calls, secrecy |
| `money` | transfer, cash_handoff, crypto, gold, gift_card |
| `target` | elderly, youth, investors, low_credit |

A prediction is a set of parts. It counts as a **hit** if an official alert in
the next 180 days contains all of those parts.

### Generators

The model has four generators. Each one is a generic mechanism, and none of
them names a specific outcome.

| Generator | Logic |
|---|---|
| **event** | Payouts, data breaches, outages and asset booms create new lures. |
| **substitution** | When a countermeasure hardens a control point (SMS channel, phone identity, bank rails, app installs), crime moves to the bypass routes for that point. Bypasses are limited to parts already seen in Korea or documented abroad. |
| **import** | Techniques documented abroad that haven't been seen in Korea yet. |
| **recombination** | Pairs of active parts that have never been reported together. *Disabled in the forward forecast; see the results below.* |

### Scoring

1. Each generator starts with a prior.
2. Signals multiply it by likelihood ratios: freshness, event size, and how many countermeasures agree.
3. Generators combine by noisy-OR.
4. Priority = probability × harm weight.
5. Priors are re-learned at every cutoff, using only predictions whose window has already closed. Standing predictions are re-issued once per window, so slow hazards like imports are learned as a rate per window.

## Data (data/)

- **alerts.csv**
  - 30 official alerts, Jan 2024 – Nov 2026, each with a source URL.
  - 10 seed rows describing patterns that existed before 2024.
- **context_events.csv**: 10 dated events. Each is dated to when it became public.
- **countermeasures.csv**: 5 dated countermeasures.
- **foreign_techniques.csv**: 18 techniques documented abroad.
  - These come from background knowledge, not fetched sources, and are marked "verify".
  - 10 of the 18 later appeared in Korea. That ratio reflects selection by someone who knows the outcome (see the bias section below).

## Backtest results

- Monthly cutoffs from Feb 2024. Horizon 180 days. K = 10.
- Precision is measured on the 29 cutoffs whose window has fully closed.

| | Precision@10 | Novel-part recall | Notes |
|---|---|---|---|
| **Model** | 0.22 | **0.24** (6/25) | Brier 0.108 vs 0.114 for a constant rate |
| Momentum: what's been frequent recently | **0.45** | 0.00 | Wins on recurrences, can never name anything new |
| Random, same list turnover as the model | 0.23 | 0.12 | Fair comparison for recall |
| Random, brand-new list every month | 0.22 | 0.28 | About 7× the model's turnover, so it gets far more guesses |
| Model without recombination | 0.25 | 0.36 | |
| Model without substitution | 0.12 | 0.12 | Substitution does most of the work |

### What was anticipated

Six techniques were on the watch-list before their first official alert:

| Technique | Official alert | Came from |
|---|---|---|
| Victim calls a fake number | A11, Feb 2025 | phone-identity controls + callback phishing abroad |
| Self-confinement | A14, Aug 2025 | import of "cyber kidnapping" |
| Breach-compensation phishing | A20, Dec 2025 | event |
| Gold laundering | A22, Feb 2026 | bank-rail controls + gold couriers abroad |
| eSIM fraud | A26, Jul 2026 | phone-identity controls |
| Gift-card laundering | A27, Aug 2026 | bank-rail controls |

### What was missed

19 novel parts were missed. These include:
- new pretexts with no mechanism behind them: card-delivery courier, community-centre official, kidnapping, shopping
- target refinements such as women 60+
- Korea-specific rails such as virtual accounts and old phones
- deepfake (it was on the list, but not inside the 6-month window before the alert)

### Honest reading

- **The useful signal is displacement after countermeasures.** It is the only generator that clearly beats chance on new techniques.
- **The model does not beat random on overall precision.** For "what will be warned about again", use the momentum list. The forecast file carries both lists.
- **Recombination hurt.** It was removed *after* seeing these numbers. That is a choice made on test data, so the backtest number for the reduced model would be optimistic. The frozen forward forecast is the clean test of that change.

## Bias and limits

1. **Hindsight.** The author of the mechanism tables, the foreign list and the part names knew what happened in 2024–2026. The tables were written as generic economics ("harden X → bypass via Y"), but bias can't be ruled out. Only the forward forecast is free of it.
2. **Small sample.** 30 alerts, 25 novel parts. One extra hit changes recall by 4 points.
3. **Lead time is not a meaningful metric here.** The median lead is about 163 days, but it is capped by the 180-day lookback. In practice the hits were standing predictions that sat on the list for months.
4. **Fast events are invisible at monthly cutoffs.** For example, the NIRS fire was followed by an alert 4 days later. A real system would run daily.
5. **Parts are hand-labelled.** Two alerts (A26, A28) were coded from their titles only. First-seen dates rest on one official source rather than two independent ones.
6. **Brier pairs are correlated,** because the same candidate is scored at many monthly cutoffs.

## Forward forecast (frozen 2026-12-08, window to 2027-06-30)

The forecast file is `output/forecast_2026-12-08.json`, with a SHA-256 in the `.sha256` file next to it. The checker refuses to score the forecast if the file has been edited.

| # | Parts | p | Why |
|---|---|---|---|
| 1 | incident_compensation | 0.77 | autumn 2026 financial-sector data leaks |
| 2 | control:victim_calls | 0.34 | SIM-box ban + face verification |
| 3 | money:crypto_atm (**new to Korea**) | 0.30 | bank-rail controls + abroad |
| 4–7 | messenger / email / eSIM swap / account takeover | 0.34 | phone-identity controls |
| 8–10 | cash handoff / crypto / gold | 0.21 | bank-rail controls |

Only one item is new to Korea, so most of the list predicts further displacement onto routes already in use.

### Scoring the forecast later

1. When a new FSS/FSC/Police/KISA alert comes out, add a row to `data/alerts.csv`.
2. Run `check.py`.
3. After 2027-06-30 it also prints a Brier score.

## Ethics

- Warnings are written at a defensive, high-level level.
- No scripts and no step-by-step methods.
- No phone numbers, accounts or named individuals.
- Inputs are official public alerts only.

## Calibration (v2)

The goal of calibration is for a stated probability to mean what it says: if the model says 0.7, the event should happen about 7 times in 10.

**Method:** `scamcast/calibrate.py` applies Platt scaling to the raw score: `p = sigmoid(a + b·logit(raw))`.
- It is refitted every month.
- Each refit uses only predictions whose 180-day window has already closed.
- A standing prediction counts once per window, so a prediction repeated every month is not counted six times.
- An L2 penalty pulls the fit toward "no change" (a = 0, b = 1) until enough evidence has built up.
- The penalty strength (4) was fixed before testing. It was not tuned.

**Out-of-sample test** (`python3 scamcast/calib_eval.py`, which writes `output/calibration.json`):
- 114 independent predictions
- base rate 22%

| | Brier | Log loss | ECE |
|---|---|---|---|
| Raw model | 0.146 | 0.481 | 0.077 |
| Calibrated | 0.147 | 0.483 | 0.076 |
| Constant 22% | 0.171 | 0.526 | — |

| Model said | Raw: n | Raw: happened | Calibrated: n | Calibrated: happened |
|---|---|---|---|---|
| 0.0–0.1 | 52 | 0.12 | 46 | 0.13 |
| 0.1–0.2 | 20 | 0.15 | 19 | 0.05 |
| 0.2–0.3 | 19 | 0.16 | 24 | 0.21 |
| 0.3–0.4 | 13 | 0.46 | 15 | 0.40 |
| 0.6–0.8 | 10 | 0.70 | 10 | 0.70 |

**Reading:**
- The raw model was already roughly calibrated, with an average gap of about 8 points between what it said and what happened.
- The calibrator has not improved on it yet. It needs more resolved predictions first.
- The latest fit (a = −0.11, b = 0.74) pulls extreme probabilities toward the middle, which is the usual fix for an overconfident model.
- High-confidence buckets hold only about 10 predictions. A 95% interval at that size is roughly ±30 points, so "70% means 70%" is plausible but not yet proven.
- Each quarter adds about 10–15 resolved predictions. Expect a trustworthy reliability chart after about 2 more years of data.

**Frozen forecast:**
- `output/forecast_2026-12-08_v2-calibrated.json` reports calibrated probabilities. The raw values are kept in `probability_raw`.
- The v1 file is left untouched, so the two can be compared when the window closes.

## Automatic ingestion (step 1 of the live feed)

The pipeline collects new official scam alerts and queues them for a person to check:

```
python3 scamcast/ingest.py            # fetch new official releases -> data/inbox.jsonl
python3 scamcast/review.py list       # what's waiting
python3 scamcast/review.py show 0     # suggested parts, evidence, "신종" sentences
python3 scamcast/review.py accept 0 --add money:gift_card --drop channel:call
python3 scamcast/review.py reject 1 --reason "product warning, not a technique"
python3 -m unittest discover tests    # offline tests (fixtures are invented test pages)
```

**What it does:**
1. Reads the list pages named in `scamcast/sources.json`:
   - **FSC press releases** and **KISA press releases**: structure checked on 2026-12-07
   - **Police (korea.kr)** and **FSS alerts board**: patterns are unverified, so check them on the first run
2. Keeps titles that look like scam alerts (보이스피싱, 스미싱, 사칭, 소비자경보…) and drops product warnings such as ETF or leverage alerts.
3. Fetches the detail page and strips menus, scripts and footers.
4. Suggests parts using a Korean keyword list (`lexicon.py`). A part is marked **strong** when it appears in the title or more than once in the body.
5. Pulls out sentences that announce something new (신종, 변종, 최근 확인).
6. Nothing becomes ground truth until a person accepts it with `review.py`.
7. A part name never used before needs explicit confirmation, so a typo can't turn into a "new technique".

**Being polite to the sites:**
- reads robots.txt
- waits 2 seconds between requests
- sends a clear User-Agent
- stops a source after 3 errors
- remembers seen IDs in `data/seen.json`, so repeat runs fetch nothing new

**Running it daily:**
- `.github/workflows/ingest.yml` runs the tests, then ingests every morning at 09:17 KST, then opens a pull request with any new items for review.
- GitHub's servers are outside Korea. If a government site blocks foreign IPs, run it on your own machine with cron instead:
  `17 9 * * * cd ~/scam-forecast && python3 scamcast/ingest.py`

**Known gaps:**
- Police and FSS list patterns need a live check.
- Some releases are PDF/HWP attachments only, so for those the suggestions come from the title alone.
- Keyword suggestions over-include common words like 전화 and 문자. Review takes about 1 minute per alert.

## Public page (step 2)

```
python3 scamcast/backtest.py && python3 scamcast/calib_eval.py && python3 scamcast/build_site.py
open docs/index.html
```

`build_site.py` writes one self-contained page, `docs/index.html`, in Korean and English (a toggle switches between them). It uses no external scripts, fonts or trackers.

**Sections:**
- **Watch-list:** the frozen forecast with live status (pending / confirmed / missed), a calibrated probability for each item and a plain-language warning.
- **Latest official alerts:** each alert with its parts and a link to the source.
- **Alerts per quarter:** a chart, with a table view.
- **Calibration chart:** what the model said vs. what happened, with a table view.
- **Backtest track record:** the model against the baselines.
- **Method and limits.**

**Hosting:** in your GitHub repo, go to Settings → Pages → *Deploy from branch* → `main` / `docs`.
- `.github/workflows/site.yml` rebuilds the page every time `data/` changes on `main`, for example after you merge an ingest PR.
- The light/dark theme follows the system, or the ◐ button.


## Hybrid review (automatic labelling with a human check)

Every morning the `daily-ingest` workflow fetches new alerts, filters them, and runs `scamcast/autoreview.py`.

**An alert is accepted automatically only if all of these hold:**
- it is not a duplicate: same title, or an alert within 7 days sharing a lure or money part
- it has a clear lure (`pretext:`) or money part
- it adds **no new part**, so nothing would count as a new technique
- it doesn't call itself new (신종 / 변종 / 새로운 수법). The legal term 신종피싱 is ignored.
- it isn't a round-up listing more than 6 parts

**Everything else is held for a person.** The workflow opens or updates a GitHub issue labelled `review-needed`, listing:
- each held alert
- its suggested parts
- the reason it was held

To handle it: `git pull`, then `python3 scamcast/review.py list`, accept or reject, `./update.sh site`, and push.

**Integrity rules:**
- **Blind:** `autoreview.py` never reads the forecast files, so the labels can't drift toward what the model predicted.
- **Marked:** automatic rows carry `AUTO` in the `note` column, and human ones carry `HUMAN`. The public page shows both counts, and tags automatic rows with "· auto".
- **Logged:** every decision, with its reasons, is appended to `data/review_log.jsonl`.
- **Checked against real decisions:** replayed on the 10 alerts reviewed by hand on 2026-12-07, it accepted 2 and held 8.
  - All three duplicates were held.
  - The new proxy-purchase technique was held.
  - Its parts were less complete than the human labels, which is why anything new goes to a person.

Preview without changing anything: `python3 scamcast/autoreview.py --dry-run`


## Learned bypass table (step 4)

The substitution rule no longer depends only on a hand-written list of "if X is blocked, criminals move to Y". `learn_bypass()` in `scamcast/model.py` learns those routes from the data.

1. For each countermeasure, it compares official alerts in the 12 months **before** and **after** (never past the forecast date).
2. **Difference-in-differences:** a part counts as a substitute only if its share of alerts rose **more than parts in general** after that countermeasure. New parts appear all the time, with or without a crackdown.
3. Each rise is a success and each non-rise a failure, updating a **Beta prior**:
   - routes on the expert list start at 0.67
   - routes the data has to discover start at 0.2, and need a posterior ≥ 0.45 from at least 2 countermeasures before they're used
4. The learned weight scales the substitution likelihood ratio, so a route the data keeps confirming ranks higher and one it never confirms fades.

**Result (backtest, recombination off, same settings otherwise):**

| Bypass table | Precision@10 | New techniques caught early | Brier |
|---|---|---|---|
| Hand-written | 0.266 | 9 / 26 | 0.150 |
| Learned | 0.269 | 9 / 26 | 0.151 |

There's no meaningful difference yet. That's expected: there are only 5 countermeasures, and most fall in the same 12 months, so their effects overlap.
- The value is that the table now **updates itself** as the daily feed adds alerts and countermeasures.
- It can surface routes nobody wrote down. It has already found gift cards, cash pickups and mule-account recruitment rising after phone-identity controls.
- Treat those discoveries as hypotheses. With overlapping countermeasures, a general 2026 trend can look like a response to one specific crackdown.

From forecast v3 on, the substitution routes come from the learned table. The public page shows the current table under **"Where criminals moved after each crackdown"**.

Add new countermeasures to `data/countermeasures.csv` as they're announced (date, control points, source). That is what the table learns from.


## Crackdowns are collected automatically too

The learned bypass table needs to know when a route was blocked, so the daily run also watches for crackdown announcements in the same FSC/FSS/police releases.
- **Detected:** a scam word plus a policy word (시행, 도입, 개정, 의무화, 금지, 차단, 공유…). Results, meetings, education and insurance-fraud notices are excluded.
- **Mapped to the route it blocks:**
  - `bank_rails`: accounts, payment stops, FDS
  - `phone_identity`: phone activation, burner phones, caller-ID spoofing
  - `sms_channel`: bulk SMS
  - `app_install`: malicious apps
- Victim-refund measures are deliberately not mapped, because they don't block anything.
- **Hybrid, like alerts:** a crackdown whose title names exactly one route is added to `data/countermeasures.csv` automatically (marked `AUTO`). Anything else is held in the same review issue, shown as **CRACKDOWN**.
- **To accept a held one:** `python3 scamcast/review.py accept N --points phone_identity`
- **Backfill:** `review.py refilter` re-checks old policy releases already in the inbox, and recovers crackdown announcements that were filtered out before this existed.

---

Built with AI-assisted development (Claude).
