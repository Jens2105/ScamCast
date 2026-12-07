"""Build the public page: docs/index.html (GitHub Pages serves /docs).

  python3 scamcast/build_site.py

Reads data/alerts.csv, the newest frozen forecast in output/, output/backtest.json
and output/calibration.json (run backtest.py and calib_eval.py first).
One self-contained HTML file: no external scripts, fonts or trackers.
"""
from __future__ import annotations

import datetime as dt
import glob
import html
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scamcast.model import INCLUDE_AT, MIN_CHECKS_NEW, learn_bypass, load_data  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "index.html")
OFFICIAL = ("FSS", "FSC", "Police", "KISA", "MSIT", "Gov")

# ---------------------------------------------------------------- wording
PART_NAMES = {  # part -> (ko, en)
    "pretext:institution": ("기관 사칭", "agency impersonation"),
    "pretext:loan": ("대출 빙자", "loan offer"),
    "pretext:payout": ("지원금·환급", "payout / refund"),
    "pretext:incident_compensation": ("유출·사고 보상", "breach compensation"),
    "pretext:system_outage": ("전산 장애", "system outage"),
    "pretext:investment": ("투자", "investment"),
    "pretext:family_acquaintance": ("가족·지인 사칭", "family / friend"),
    "pretext:wedding_funeral": ("청첩장·부고", "wedding / funeral"),
    "pretext:public_fine": ("과태료·범칙금", "fines"),
    "pretext:delivery_parcel": ("택배", "parcel delivery"),
    "pretext:card_delivery": ("카드 배송", "card delivery"),
    "pretext:card_misuse": ("카드 부정사용", "card misuse"),
    "pretext:tax_refund": ("세금 환급", "tax refund"),
    "pretext:job": ("구인·부업", "job / side gig"),
    "pretext:kidnapping": ("납치", "kidnapping"),
    "pretext:local_official": ("주민센터·세무서 사칭", "local official"),
    "pretext:shopping": ("쇼핑몰", "shopping"),
    "channel:sms": ("문자", "SMS"), "channel:call": ("전화", "call"),
    "channel:messenger": ("메신저", "messenger"), "channel:email": ("이메일", "email"),
    "channel:job_site": ("구인 사이트", "job site"), "channel:secondhand_market": ("중고거래", "second-hand market"),
    "tool:malicious_app": ("악성앱", "malicious app"), "tool:remote_app": ("원격제어앱", "remote-control app"),
    "tool:fake_site": ("가짜 사이트·앱", "fake site / app"), "tool:deepfake": ("딥페이크", "deepfake"),
    "tool:ai_persona": ("AI 가짜 전문가", "AI persona"), "tool:bait_document": ("미끼 문서", "fake documents"),
    "tool:secure_messenger": ("보안 메신저", "secure messenger"), "tool:old_phone": ("공기계", "spare phone"),
    "tool:account_takeover": ("계정 탈취", "account takeover"), "tool:esim_swap": ("eSIM 탈취", "eSIM takeover"),
    "tool:qr_code": ("QR 피싱", "QR phishing"),
    "control:self_confinement": ("셀프 감금", "self-confinement"), "control:victim_calls": ("피해자가 직접 전화", "victim calls back"),
    "control:secrecy": ("비밀 유지 요구", "secrecy demand"),
    "money:transfer": ("계좌이체", "transfer"), "money:cash_handoff": ("현금 전달", "cash handoff"),
    "money:crypto": ("가상자산", "crypto"), "money:gold": ("금", "gold"), "money:gift_card": ("상품권", "gift cards"),
    "money:virtual_account": ("가상계좌", "virtual account"), "money:mule_account": ("대포통장", "mule account"),
    "money:mortgage_loan": ("주택담보대출", "mortgage loan"), "money:crypto_atm": ("가상자산 ATM", "crypto ATM"),
    "target:general": ("일반", "general public"), "target:elderly": ("고령층", "older people"),
    "target:elderly_women": ("60대 이상 여성", "women 60+"), "target:youth": ("청년층", "young adults"),
    "target:small_business": ("소상공인", "small business"), "target:investors": ("투자자", "investors"),
    "target:low_credit": ("저신용자", "low-credit borrowers"), "target:job_seekers": ("구직자", "job seekers"),
    "target:parents": ("부모", "parents"), "target:public_servants": ("공무원", "public servants"),
}
WARN_EN_EXTRA = {   # used when a frozen forecast has no warning text for a part
    "control:secrecy": "Being told not to tell family, the bank or the police. That demand alone means it's a scam.",
    "money:mule_account": "Offers to rent, buy or 'borrow' your bank account or debit card, even for a loan or a side job.",
    "money:virtual_account": "Being asked to pay into a virtual account in a different name from the lender/seller.",
}
WARN_KO = {
    "control:secrecy": "가족·은행·경찰에게 알리지 말라는 요구. 그 말 자체가 사기 신호입니다.",
    "money:mule_account": "대출·부업을 이유로 통장이나 체크카드를 빌려달라·팔라는 제안.",
    "money:virtual_account": "판매자·대출업체와 다른 명의의 가상계좌로 입금하라는 요구.",
    "money:gift_card": "상품권 구매를 요구하거나 '구매 실적'을 위해 카드를 빌려달라는 경우.",
    "money:gold": "금을 사라는 요구, 또는 금을 팔 때 제3자 명의 계좌로 대금이 들어오는 경우.",
    "money:crypto_atm": "가상자산 ATM·키오스크로 돈을 보내라는 요구.",
    "money:crypto": "'기관'이 예금을 가상자산으로 옮기라고 하는 경우.",
    "money:cash_handoff": "현금을 직접 받으러 오는 사람.",
    "control:victim_calls": "확인하라며 전화번호를 알려주는 문자·전화. 공식 번호를 직접 찾아서 거세요.",
    "tool:esim_swap": "신청하지 않은 유심·eSIM 변경 알림, 갑자기 신호가 끊긴 뒤 계정 알림이 오는 경우.",
    "tool:account_takeover": "지인 계정으로 온 인증번호·송금·링크 요청.",
    "channel:email": "채무·보상·환급을 이유로 회신·코인·클릭을 요구하는 이메일.",
    "channel:messenger": "'보안상' 이유로 전화에서 메신저로 옮기자는 요구.",
    "pretext:incident_compensation": "개인정보 유출·장애를 언급하며 '보상'이나 '특별대출'을 안내하는 연락.",
}


def label(part):
    ko, en = PART_NAMES.get(part, (part.split(":", 1)[1].replace("_", " "),) * 2)
    return ko, en


def esc(s):
    return html.escape(str(s), quote=True)


def bi(ko, en):
    return f'<span lang="ko">{esc(ko)}</span><span lang="en">{esc(en)}</span>'


def bi_svg(ko, en):
    """Bilingual text inside SVG: <span> would end the SVG in the HTML parser, so use <tspan>."""
    return f'<tspan lang="ko">{esc(ko)}</tspan><tspan lang="en">{esc(en)}</tspan>'


def chips(parts):
    out = []
    for p in sorted(parts):
        ko, en = label(p)
        out.append(f'<span class="chip" title="{esc(p)}">{bi(ko, en)}</span>')
    return "".join(out)


# ---------------------------------------------------------------- data
def newest_forecast():
    files = sorted(glob.glob(os.path.join(ROOT, "output", "forecast_*.json")))
    path = files[-1]   # newest date; for the same date the highest version (v1 < v2 < v3)
    with open(path, encoding="utf-8") as f:
        return json.load(f), os.path.basename(path)


def load_json(name):
    with open(os.path.join(ROOT, "output", name), encoding="utf-8") as f:
        return json.load(f)


def forecast_status(fc, alerts, today):
    start, end = (dt.date.fromisoformat(x) for x in fc["window"])
    new = [a for a in alerts if not a["seed"] and start <= a["date"] <= end
           and any(o in a["org"] for o in OFFICIAL)]
    rows = []
    for it in fc["anticipation_list"]:
        hit = next((a for a in new if set(it["requires_parts"]) <= a["parts"]), None)
        state = "hit" if hit else ("miss" if today > end else "pending")
        rows.append((it, state, hit))
    return rows, start, end


# ---------------------------------------------------------------- charts (inline SVG)
def bar_path(x, y, w, h, r=4):
    """Bar anchored to the baseline, rounded only at the data end (top)."""
    r = min(r, w / 2, h)
    if h <= 0:
        return ""
    return (f"M{x:.1f},{y + h:.1f} V{y + r:.1f} Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} "
            f"H{x + w - r:.1f} Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f} V{y + h:.1f} Z")


def quarterly_chart(alerts):
    real = [a for a in alerts if not a["seed"]]
    first = {}
    for a in alerts:
        for p in a["parts"]:
            first.setdefault(p, a)
    q = lambda d: f"{d.year} Q{(d.month - 1) // 3 + 1}"
    counts = Counter(q(a["date"]) for a in real)
    novel = Counter(q(a["date"]) for p, a in first.items() if not a["seed"])
    start, end = min(a["date"] for a in real), max(a["date"] for a in real)
    quarters, y, m = [], start.year, ((start.month - 1) // 3) * 3 + 1
    while dt.date(y, m, 1) <= end:
        quarters.append(q(dt.date(y, m, 1)))
        m += 3
        if m > 12:
            y, m = y + 1, 1
    W, H, L, B, T = 640, 220, 32, 28, 12
    ymax = max(counts.values()) + 1
    bw = (W - L - 8) / len(quarters)
    svg = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-labelledby="qc-t" class="chart">',
           '<title id="qc-t">Official scam alerts per quarter</title>']
    for t in range(0, ymax + 1, 2):
        yy = H - B - (H - B - T) * t / ymax
        svg.append(f'<line class="grid" x1="{L}" x2="{W - 4}" y1="{yy:.1f}" y2="{yy:.1f}"/>'
                   f'<text class="tick" x="{L - 6}" y="{yy + 4:.1f}" text-anchor="end">{t}</text>')
    for i, qq in enumerate(quarters):
        n = counts.get(qq, 0)
        h = (H - B - T) * n / ymax
        x = L + i * bw + 1
        w = bw - 2  # 2px surface gap between adjacent bars
        tip = json.dumps({"ko": f"{qq}: 공식 경보 {n}건, 새 요소 {novel.get(qq, 0)}개",
                          "en": f"{qq}: {n} official alerts, {novel.get(qq, 0)} new parts"}, ensure_ascii=False)
        svg.append(f'<rect class="hit" x="{L + i * bw:.1f}" y="{T}" width="{bw:.1f}" height="{H - B - T}" '
                   f'data-tip=\'{esc(tip)}\' tabindex="0"/>')
        if n:
            svg.append(f'<path class="bar" d="{bar_path(x, H - B - h, w, h)}"/>')
        if i % 2 == 0:
            svg.append(f'<text class="tick" x="{x + w / 2:.1f}" y="{H - 8}" text-anchor="middle">'
                       f'{qq.replace(" ", "")}</text>')
    svg.append(f'<line class="axis" x1="{L}" x2="{W - 4}" y1="{H - B}" y2="{H - B}"/></svg>')
    table = "".join(f"<tr><td>{qq}</td><td>{counts.get(qq, 0)}</td><td>{novel.get(qq, 0)}</td></tr>"
                    for qq in quarters)
    return "".join(svg), table


def calibration_chart(cal):
    rows = cal["raw"]["table"]
    W, H, L, B, T, R = 370, 300, 54, 36, 12, 12
    sx = lambda p: L + (W - L - R) * p
    sy = lambda p: H - B - (H - B - T) * p
    svg = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-labelledby="cc-t" class="chart square">',
           '<title id="cc-t">Calibration: stated probability vs observed frequency</title>']
    for t in (0, .25, .5, .75, 1):
        svg.append(f'<line class="grid" x1="{L}" x2="{W - R}" y1="{sy(t):.1f}" y2="{sy(t):.1f}"/>'
                   f'<text class="tick" x="{L - 6}" y="{sy(t) + 4:.1f}" text-anchor="end">{int(t * 100)}%</text>'
                   f'<text class="tick" x="{sx(t):.1f}" y="{H - B + 16}" text-anchor="middle">{int(t * 100)}%</text>')
    svg.append(f'<line class="ref" x1="{sx(0)}" y1="{sy(0)}" x2="{sx(1)}" y2="{sy(1)}"/>')
    svg.append(f'<text class="tick" x="{sx(.97):.1f}" y="{sy(.93):.1f}" text-anchor="end">'
               f'{bi_svg("완벽한 보정", "perfect calibration")}</text>')
    for r in rows:
        tip = json.dumps({"ko": f"예측 {r['said']:.0%} → 실제 {r['happened']:.0%} (n={r['n']})",
                          "en": f"said {r['said']:.0%} → happened {r['happened']:.0%} (n={r['n']})"})
        rad = 4 + min(6, r["n"] ** 0.5 / 1.5)
        svg.append(f'<circle class="dot" cx="{sx(r["said"]):.1f}" cy="{sy(r["happened"]):.1f}" r="{rad:.1f}"/>'
                   f'<circle class="hit" cx="{sx(r["said"]):.1f}" cy="{sy(r["happened"]):.1f}" r="{rad + 8:.1f}" '
                   f'data-tip=\'{esc(tip)}\' tabindex="0"/>')
    svg.append(f'<text class="axis-title" x="{(L + W - R) / 2}" y="{H - 4}" text-anchor="middle">'
               f'{bi_svg("모델이 말한 확률", "what the model said")}</text>')
    svg.append(f'<text class="axis-title" transform="translate(11,{(T + H - B) / 2}) rotate(-90)" '
               f'text-anchor="middle">{bi_svg("실제 발생 비율", "what happened")}</text></svg>')
    table = "".join(f"<tr><td>{r['bin']}</td><td>{r['n']}</td><td>{r['said']:.2f}</td><td>{r['happened']:.2f}</td></tr>"
                    for r in rows)
    return "".join(svg), table


POINT_NAMES = {
    "bank_rails": ("은행 계좌 통제", "Bank-account controls"),
    "phone_identity": ("휴대폰 명의·번호 통제", "Phone identity controls"),
    "sms_channel": ("문자 차단", "SMS blocking"),
    "app_install": ("악성앱 차단", "Malicious-app blocking"),
}


def bypass_section(alerts, cms, foreign, today):
    table = learn_bypass(today, alerts, cms, foreign)
    blocks = []
    for point in ("bank_rails", "phone_identity", "sms_channel", "app_install"):
        rows = [(p, st) for p, st in table.get(point, {}).items()
                if st["hand"] or (st["mean"] >= INCLUDE_AT and st["checks"] >= MIN_CHECKS_NEW)]
        rows.sort(key=lambda x: -x[1]["mean"])
        lis = []
        for part, st in rows[:6]:
            ko, en = label(part)
            tag = "" if st["hand"] else ('<span class="new">' + bi("데이터가 발견", "found by data") + "</span>")
            ev = bi(f"규제 {st['checks']}건 중 {st['rises']}건 후 증가", f"rose after {st['rises']} of {st['checks']} countermeasures") \
                if st["checks"] else bi("아직 증거 없음 (사전 지식)", "no evidence yet (prior only)")
            lis.append(f'<li class="bp"><span class="chip">{bi(ko, en)}</span>{tag}'
                       f'<div class="prob"><div class="track"><div class="fill" style="width:{st["mean"] * 100:.0f}%"></div></div>'
                       f'<span class="pv">{st["mean"]:.2f}</span></div><div class="small">{ev}</div></li>')
        ko, en = POINT_NAMES[point]
        blocks.append(f'<div><h3>{bi(ko, en)} →</h3><ul class="wl">{"".join(lis)}</ul></div>')
    return '<div class="bpgrid">' + "".join(blocks) + "</div>"


# ---------------------------------------------------------------- page
def build(today=None):
    today = today or dt.date.today()
    alerts, _events, cms, foreign = load_data()
    fc, fc_name = newest_forecast()
    bt, cal = load_json("backtest.json"), load_json("calibration.json")
    rows, start, end = forecast_status(fc, alerts, today)
    real = [a for a in alerts if not a["seed"]]
    hits = sum(1 for _, s, _ in rows if s == "hit")
    n_auto = sum(1 for a in real if a.get("note", "").startswith("AUTO"))

    status_html = {
        "hit": bi("✓ 적중", "✓ Confirmed"),
        "miss": bi("✕ 빗나감", "✕ Missed"),
        "pending": bi("◷ 대기", "◷ Pending"),
    }
    watch = []
    for it, state, hit in rows:
        p = it["probability"]
        warn_en = it.get("warning", "") or " ".join(WARN_EN_EXTRA.get(x, "") for x in it["requires_parts"]).strip()
        warn_ko = " ".join(WARN_KO.get(x, "") for x in it["requires_parts"]).strip() or warn_en
        new = '<span class="new">' + bi("국내 미확인", "new to Korea") + '</span>' if it.get("new_to_korea") else ""
        hit_line = (f'<div class="small">{bi("확인: ", "Confirmed by: ")}<a href="{esc(hit["url"])}">'
                    f'{esc(hit["date"])} {esc(hit["title"])}</a></div>') if hit else ""
        watch.append(f'''<li class="watch">
  <div class="w-head"><span class="rank">{it["rank"]}</span>{chips(it["requires_parts"])}{new}
    <span class="status {state}">{status_html[state]}</span></div>
  <div class="w-body"><div class="prob"><div class="track"><div class="fill" style="width:{p * 100:.0f}%"></div></div>
    <span class="pv">{p:.0%}</span></div>
  <p class="warn">{bi(warn_ko, warn_en)}</p>{hit_line}</div></li>''')

    recent = []
    for a in sorted(real, key=lambda a: a["date"], reverse=True)[:12]:
        auto = ' <span class="small">· auto</span>' if a.get("note", "").startswith("AUTO") else ""
        recent.append(f'<tr><td class="num">{a["date"]}</td><td>{esc(a["org"])}{auto}</td>'
                      f'<td><a href="{esc(a["url"])}">{esc(a["title"])}</a><div>{chips(a["parts"])}</div></td></tr>')

    m, base = bt["model"], bt["baselines"]
    rnd = base.get("random_same_churn_as_model", base.get("random_fresh_list_monthly"))
    qsvg, qtable = quarterly_chart(alerts)
    csvg, ctable = calibration_chart(cal)
    caught = "".join(f"<li>{chips([p])} <span class='small'>{esc(aid)}</span></li>" for p, (aid, _) in m["caught"].items())

    ctx = {"fc_issued": fc["issued"], "start": start, "end": end, "fc_name": fc_name,
           "last_alert": max(a["date"] for a in real), "n_cal": cal["n_predictions"],
           "brier_raw": cal["raw"]["brier"], "brier_const": cal["constant_rate"]["brier"],
           "n_auto": n_auto, "n_human": len(real) - n_auto}
    template = TEMPLATE
    for i, t in enumerate(_texts(ctx)):   # bilingual copy goes in before .format()
        template = template.replace("{{" + str(i) + "}}", t.replace("{", "{{").replace("}", "}}"))
    page = template.format(
        updated=today, n_alerts=len(real), last_alert=max(a["date"] for a in real),
        fc_name=esc(fc_name), fc_issued=fc["issued"], start=start, end=end,
        days_left=max(0, (end - today).days), hits=hits, n_items=len(rows),
        watch="".join(watch), recent="".join(recent),
        p_model=m["precision_at_k"], p_mom=base["momentum"]["precision_at_k"], p_rnd=rnd["precision_at_k"],
        r_model=m["novel_recall"], r_mom=base["momentum"]["novel_recall"], r_rnd=rnd["novel_recall"],
        n_caught=m["novel_parts_caught"], n_novel=m["novel_parts_total"], caught=caught,
        brier_raw=cal["raw"]["brier"], brier_const=cal["constant_rate"]["brier"], ece=cal["raw"]["ece"],
        n_cal=cal["n_predictions"], bypass=bypass_section(alerts, cms, foreign, today), qsvg=qsvg, qtable=qtable, csvg=csvg, ctable=ctable,
    )
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(page)
    return OUT


TEMPLATE = """<!DOCTYPE html>
<html lang="ko" data-lang="ko">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ScamCast — 보이스피싱 수법 예측 / Korean voice-phishing forecast</title>
<meta name="description" content="Scam-intelligence pipeline that turns Korean regulator and police alerts into structured fraud intelligence, plus a backtested forecast of emerging voice-phishing techniques.">
<style>
:root{{color-scheme:light;--page:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--grid:#e7e7e7;--axis:#c2c2c2;
--ring:rgba(11,11,11,.10);--s1:#257de0;--good:#0aac23;--good-ink:#006c10;--crit:#dc3c3d;--chip:#f0f0f0;--track:#ececec}}
@media (prefers-color-scheme:dark){{:root:where(:not([data-theme=light])){{color-scheme:dark;--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;
--grid:#303030;--axis:#474747;--ring:rgba(255,255,255,.10);--s1:#338ced;--good-ink:#53c556;--chip:#262626;--track:#2a2a2a}}}}
:root[data-theme=dark]{{color-scheme:dark;--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;--axis:#474747;
--ring:rgba(255,255,255,.10);--s1:#338ced;--good-ink:#53c556;--chip:#262626;--track:#2a2a2a}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--page);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI","Apple SD Gothic Neo","Malgun Gothic",sans-serif}}
[data-lang=ko] [lang=en],[data-lang=en] [lang=ko]{{display:none}}
main{{max-width:980px;margin:0 auto;padding:24px 16px 64px}}
header{{display:flex;flex-wrap:wrap;gap:12px;align-items:flex-start;justify-content:space-between}}
h1{{font-size:26px;margin:0 0 4px}} h2{{font-size:19px;margin:0 0 4px}}
.sub,.small,.tick,.axis-title{{color:var(--ink2)}} .small{{font-size:13px}}
.toggles button{{font:inherit;font-size:13px;border:1px solid var(--ring);background:var(--surface);color:var(--ink);border-radius:8px;padding:6px 10px;cursor:pointer}}
.card{{background:var(--surface);border:1px solid var(--ring);border-radius:14px;padding:20px;margin-top:16px}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:16px}}
.stat{{background:var(--surface);border:1px solid var(--ring);border-radius:14px;padding:14px 16px}}
.stat b{{display:block;font-size:28px;line-height:1.1}} .stat span{{font-size:13px;color:var(--ink2)}}
ul.wl{{list-style:none;padding:0;margin:12px 0 0}} .watch{{border-top:1px solid var(--grid);padding:12px 0}}
.w-head{{display:flex;flex-wrap:wrap;gap:6px;align-items:center}}
.rank{{font-weight:700;width:22px;color:var(--ink2);font-variant-numeric:tabular-nums}}
.chip{{display:inline-block;background:var(--chip);border-radius:999px;padding:1px 9px;font-size:13px;margin:2px 4px 2px 0}}
.new{{font-size:12px;font-weight:600;border:1px solid var(--s1);color:var(--ink);border-radius:999px;padding:0 8px}}
.status{{margin-left:auto;font-size:13px;font-weight:600}} .status.hit{{color:var(--good-ink)}} .status.miss{{color:var(--crit)}} .status.pending{{color:var(--ink2)}}
.prob{{display:flex;align-items:center;gap:10px;margin:6px 0 2px 28px}}
.track{{flex:0 1 260px;height:8px;background:var(--track);border-radius:4px;overflow:hidden}}
.fill{{height:100%;background:var(--s1);border-radius:0 4px 4px 0}}
.pv{{font-variant-numeric:tabular-nums;font-weight:600}} .warn{{margin:2px 0 0 28px}} .watch .small{{margin-left:28px}}
table{{width:100%;border-collapse:collapse;font-size:14px}} td,th{{text-align:left;padding:8px 6px;border-top:1px solid var(--grid);vertical-align:top}}
th{{color:var(--ink2);font-weight:600}} .num{{font-variant-numeric:tabular-nums;white-space:nowrap}}
a{{color:inherit;text-decoration-color:var(--axis)}} a:hover{{text-decoration-color:var(--ink)}}
.grid2{{display:grid;grid-template-columns:3fr 2fr;gap:16px}} @media (max-width:760px){{.grid2{{grid-template-columns:1fr}}}}
.chart{{width:100%;height:auto;display:block;margin-top:8px}} .chart.square{{max-width:380px}}
.chart .grid{{stroke:var(--grid);stroke-width:1}} .chart .axis{{stroke:var(--axis);stroke-width:1}}
.chart .ref{{stroke:var(--axis);stroke-width:1.5;stroke-dasharray:4 4}}
.chart .bar{{fill:var(--s1)}} .chart .dot{{fill:var(--s1);stroke:var(--surface);stroke-width:2}}
.chart .hit{{fill:transparent;cursor:default}} .chart .hit:hover+.bar,.chart .hit:focus{{outline:none}}
.chart text{{font-size:11px;fill:var(--ink2)}} .chart .axis-title{{font-size:12px}}
details{{margin-top:8px}} summary{{cursor:pointer;color:var(--ink2);font-size:13px}}
#tip{{position:fixed;pointer-events:none;background:var(--surface);color:var(--ink);border:1px solid var(--ring);border-radius:8px;
padding:6px 10px;font-size:13px;box-shadow:0 4px 16px rgba(0,0,0,.12);display:none;z-index:9;max-width:260px}}
.callout{{border-left:3px solid var(--s1);padding:2px 0 2px 12px;margin:10px 0}}
@media (max-width:600px){{table.alerts td:nth-child(2),table.alerts th:nth-child(2){{display:none}}
table.alerts td.num{{font-size:12px;white-space:normal;width:64px}} .card{{padding:16px}} .prob,.warn,.watch .small{{margin-left:0}}}}
.bpgrid{{display:grid;grid-template-columns:1fr 1fr;gap:8px 24px;margin-top:8px}} @media (max-width:760px){{.bpgrid{{grid-template-columns:1fr}}}}
.bpgrid h3{{font-size:15px;margin:12px 0 0}} .bp{{padding:8px 0;border-top:1px solid var(--grid)}} .bp .prob,.bp .small{{margin-left:0}}
footer{{margin-top:24px;font-size:13px;color:var(--ink2)}}
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>ScamCast</h1>
    <div class="sub">{{0}}</div>
  </div>
  <div class="toggles"><button id="lang" type="button">English</button> <button id="theme" type="button" aria-label="theme">◐</button></div>
</header>

<div class="stats">
  <div class="stat"><b>{n_alerts}</b><span>{{1}}</span></div>
  <div class="stat"><b>{hits}/{n_items}</b><span>{{2}}</span></div>
  <div class="stat"><b>{n_caught}/{n_novel}</b><span>{{3}}</span></div>
  <div class="stat"><b>{days_left}</b><span>{{4}}</span></div>
</div>

<section class="card">
  <h2>{{5}}</h2>
  <div class="small">{{6}}</div>
  <ul class="wl">{watch}</ul>
  <p class="small">{{7}}</p>
</section>

<section class="card">
  <h2>{{8}}</h2>
  <div class="small">{{9}}</div>
  <table class="alerts"><thead><tr><th>{{10}}</th><th>{{11}}</th><th>{{12}}</th></tr></thead><tbody>{recent}</tbody></table>
</section>

<div class="grid2">
<section class="card">
  <h2>{{13}}</h2>
  <div class="small">{{14}}</div>
  {qsvg}
  <details><summary>{{15}}</summary><table><thead><tr><th>Quarter</th><th>Alerts</th><th>New parts</th></tr></thead><tbody>{qtable}</tbody></table></details>
</section>
<section class="card">
  <h2>{{16}}</h2>
  <div class="small">{{17}}</div>
  {csvg}
  <details><summary>{{15}}</summary><table><thead><tr><th>Bin</th><th>n</th><th>Said</th><th>Happened</th></tr></thead><tbody>{ctable}</tbody></table></details>
</section>
</div>

<section class="card">
  <h2>{{28}}</h2>
  <div class="small">{{29}}</div>
  {bypass}
</section>

<section class="card">
  <h2>{{18}}</h2>
  <div class="small">{{19}}</div>
  <table><thead><tr><th></th><th>{{20}}</th><th>{{21}}</th></tr></thead><tbody>
  <tr><td><b>ScamCast</b></td><td class="num"><b>{r_model:.0%}</b></td><td class="num">{p_model:.0%}</td></tr>
  <tr><td>{{22}}</td><td class="num">{r_rnd:.0%}</td><td class="num">{p_rnd:.0%}</td></tr>
  <tr><td>{{23}}</td><td class="num">{r_mom:.0%}</td><td class="num">{p_mom:.0%}</td></tr>
  </tbody></table>
  <div class="callout">{{24}}</div>
  <ul class="wl">{caught}</ul>
</section>

<section class="card">
  <h2>{{25}}</h2>
  {{26}}
</section>

<footer>{{27}}</footer>
</main>
<div id="tip" role="tooltip"></div>
<script>
(function(){{
  var root=document.documentElement, tip=document.getElementById('tip');
  function setLang(l){{root.dataset.lang=l;root.lang=l;document.getElementById('lang').textContent=l==='ko'?'English':'한국어';
    try{{localStorage.setItem('sc-lang',l)}}catch(e){{}}}}
  try{{var s=localStorage.getItem('sc-lang');if(s)setLang(s);else if(!/^ko/.test(navigator.language||''))setLang('en')}}catch(e){{}}
  document.getElementById('lang').onclick=function(){{setLang(root.dataset.lang==='ko'?'en':'ko')}};
  document.getElementById('theme').onclick=function(){{
    var dark=root.dataset.theme? root.dataset.theme==='dark' : matchMedia('(prefers-color-scheme: dark)').matches;
    root.dataset.theme=dark?'light':'dark'}};
  function show(el,x,y){{var d=JSON.parse(el.getAttribute('data-tip'));tip.textContent=d[root.dataset.lang]||d.en;
    tip.style.display='block';tip.style.left=Math.min(x+14,innerWidth-tip.offsetWidth-8)+'px';tip.style.top=(y+14)+'px'}}
  document.querySelectorAll('[data-tip]').forEach(function(el){{
    el.addEventListener('pointermove',function(e){{show(el,e.clientX,e.clientY)}});
    el.addEventListener('pointerleave',function(){{tip.style.display='none'}});
    el.addEventListener('focus',function(){{var r=el.getBoundingClientRect();show(el,r.left,r.top)}});
    el.addEventListener('blur',function(){{tip.style.display='none'}});
  }});
}})();
</script>
</body></html>"""


def _texts(ctx):
    t = [
        bi("공식 경보를 구조화하고, 다음 보이스피싱 수법을 예측합니다", "Structured Korean scam alerts and a forecast of the next voice-phishing techniques"),
        bi("수집된 공식 경보 (2024~)", "official alerts tracked (2024–)"),
        bi("현재 예측 적중", "current forecast confirmed"),
        bi("백테스트: 신종 요소 사전 포착", "backtest: new techniques flagged early"),
        bi("예측 기간 남은 일수", "days left in forecast window"),
        bi("감시 목록 (향후 6개월)", "Watch-list (next 6 months)"),
        bi(f"{ctx['fc_issued']} 고정 발표 · 기간 {ctx['start']} ~ {ctx['end']} · 확률×피해 규모 순 · 공식 경보가 해당 요소를 모두 포함하면 적중",
           f"Frozen {ctx['fc_issued']} · window {ctx['start']} – {ctx['end']} · ranked by probability × harm · confirmed when an official alert contains all listed parts"),
        bi(f"예측 파일 {ctx['fc_name']}은 SHA-256으로 고정되어 사후 수정할 수 없습니다. 확률은 과거 결과로 보정된 값입니다.",
           f"Forecast file {ctx['fc_name']} is locked with a SHA-256 hash and cannot be edited afterwards. Probabilities are calibrated on past outcomes."),
        bi("최근 공식 경보", "Latest official alerts"),
        bi(f"금융위·금감원·경찰청 발표를 매일 수집합니다. 명확한 경보는 자동 분류(예측과 분리된 고정 규칙), 신종·불명확한 경보는 사람이 검토합니다. "
           f"사람 검토 {ctx['n_human']}건 · 자동 {ctx['n_auto']}건 · 마지막 경보: {ctx['last_alert']}",
           f"FSC, FSS and police releases are collected daily. Clear-cut alerts are labelled automatically by fixed rules that never see the forecast; "
           f"new or unclear ones are checked by a person. Human-checked {ctx['n_human']} · automatic {ctx['n_auto']} · latest alert: {ctx['last_alert']}"),
        bi("날짜", "Date"), bi("기관", "Source"), bi("경보 · 요소", "Alert · parts"),
        bi("분기별 공식 경보", "Official alerts per quarter"),
        bi("막대 위에 마우스를 올리면 새로 등장한 요소 수도 보입니다", "Hover a bar for the number of new parts that quarter"),
        bi("표로 보기", "Show as table"),
        bi("확률은 믿을 만한가?", "Can you trust the probabilities?"),
        bi(f"과거 예측 {ctx['n_cal']}건: 점이 대각선에 가까울수록 정확합니다. Brier {ctx['brier_raw']} (항상 같은 확률: {ctx['brier_const']})",
           f"{ctx['n_cal']} past predictions: the closer to the diagonal, the more honest. Brier {ctx['brier_raw']} (same-number-every-time: {ctx['brier_const']})"),
        bi("백테스트 성적 (2024~2026)", "Backtest track record (2024–2026)"),
        bi("매월 그 시점까지의 정보만으로 예측하고, 이후 6개월간의 공식 경보로 채점했습니다",
           "Each month the model saw only earlier data, then was scored on the next 6 months of official alerts"),
        bi("신종 요소 사전 포착", "New techniques flagged early"),
        bi("감시 목록 적중률 (상위 10)", "Watch-list precision (top 10)"),
        bi("무작위 (같은 교체 속도)", "Random (same list turnover)"),
        bi("최근 빈도순 (모멘텀)", "Most frequent recently (momentum)"),
        bi("모멘텀은 '다시 나올 것'을 잘 맞히지만 새로운 수법은 하나도 예측하지 못합니다. ScamCast의 가치는 새로운 수법을 미리 보는 데 있습니다. 사전에 포착한 요소:",
           "Momentum is good at 'it will come back' but never names anything new. ScamCast's value is seeing new techniques early. Flagged before their first official alert:"),
        bi("방법과 한계", "Method and limits"),
        "<p>" + bi(
            "모든 경보를 6개 차원(미끼·경로·도구·통제·자금·대상)으로 분해합니다. 세 가지 규칙이 다음 수법을 제안합니다: 사건(지원금·유출·장애), 대체(규제가 막은 경로의 우회로), 해외 유입. 규칙별 신뢰도는 마감된 과거 예측으로 매달 다시 학습합니다.",
            "Every alert is broken into six dimensions (lure, channel, tool, control, money, target). Rules propose what comes next: events (payouts, breaches, outages), displacement (bypasses around new countermeasures) and imports from abroad. Each rule's reliability is re-learned monthly from predictions whose window has closed.") + "</p><ul><li>"
        + bi("작성자가 2024~2026년 결과를 알고 규칙을 만들었기 때문에 백테스트는 낙관적일 수 있습니다. 고정된 미래 예측이 진짜 시험입니다.",
             "The rules were written by someone who knew the 2024–2026 outcomes, so the backtest may be optimistic. The frozen forward forecast is the real test.") + "</li><li>"
        + bi("표본이 작습니다(경보 약 30건). 고확률 구간은 아직 검증 데이터가 적습니다.",
             "Small sample (about 30 alerts). The high-probability bins still have little data.") + "</li><li>"
        + bi("이 사이트는 특정 번호·계좌·개인을 다루지 않으며, 수법 설명은 예방 수준으로만 씁니다.",
             "No phone numbers, accounts or individuals. Techniques are described only at warning level.") + "</li></ul>",
        bi("피해가 의심되면 즉시 112 또는 금융회사에 지급정지를 요청하세요. 개인 연구 프로젝트이며 공식 기관과 무관합니다.",
           "If you think you've been scammed, call 112 or your bank right away to freeze the transfer. Personal research project, not affiliated with any agency."),
        bi("규제 이후 범죄자는 어디로 옮겨갔나 (학습된 우회 경로)", "Where criminals moved after each crackdown (learned bypass table)"),
        bi("규제가 시행될 때마다 그 전후 1년의 공식 경보를 비교해, 다른 요소보다 더 늘어난 요소를 우회 경로로 학습합니다. "
           "처음에는 전문가 목록에서 시작하고, 증거가 쌓일수록 데이터가 결정합니다. 규제 시기가 겹쳐 있어 아직 증거는 약합니다.",
           "For each countermeasure the model compares official alerts in the year before and after, and learns which parts rose more than parts in general. "
           "It starts from an expert list and lets the data take over as evidence builds up. Countermeasures overlap in time, so the evidence is still weak."),
    ]
    return t


if __name__ == "__main__":
    print("wrote", build())
