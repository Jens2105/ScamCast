"""Daily ingestion of official scam alerts into a review queue.

  python3 scamcast/ingest.py                 # fetch live sources (first 2 pages each)
  python3 scamcast/ingest.py --pages 5       # go further back
  python3 scamcast/ingest.py --fixture DIR   # offline: read <source_id>_list.html / <source_id>_<itemid>.html

Flow: list page -> links matching the source pattern -> keep titles that look
like scam alerts -> fetch the detail page -> plain text -> suggested parts
-> append to data/inbox.jsonl. Nothing reaches data/alerts.csv until a person
accepts it with review.py.

Politeness: honours robots.txt, one request every 2 s, identifies itself,
stops a source after 3 errors.
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import ssl
import sys
import time
import urllib.parse
import urllib.error
import urllib.request
import urllib.robotparser
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scamcast.lexicon import control_points, is_alert, is_countermeasure, suggest, title_key  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INBOX = os.path.join(ROOT, "data", "inbox.jsonl")
SEEN = os.path.join(ROOT, "data", "seen.json")
UA = "ScamCast-research/0.1 (personal research project; contact via GitHub)"
DELAY = 2.0
DATE_RE = re.compile(r"(20\d\d)[.\-/년]\s?(\d{1,2})[.\-/월]\s?(\d{1,2})")


# ------------------------------------------------------------ HTML helpers
class _Links(HTMLParser):
    """Collect (href, anchor text, raw offset) for every <a>."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self._cur = [], None

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._cur = [dict(attrs).get("href") or "", [], self.getpos()]

    def handle_data(self, data):
        if self._cur is not None:
            self._cur[1].append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._cur is not None:
            href, text, pos = self._cur
            self.links.append((href, " ".join(" ".join(text).split()), pos))
            self._cur = None


class _Text(HTMLParser):
    SKIP = {"script", "style", "nav", "header", "footer", "noscript"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self._skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip and data.strip():
            self.parts.append(data.strip())


def page_text(raw: str) -> str:
    p = _Text()
    p.feed(raw)
    return "\n".join(p.parts)


def _line_offsets(raw):
    offs, n = [0], 0
    for line in raw.splitlines(keepends=True):
        n += len(line)
        offs.append(n)
    return offs


def parse_list(raw: str, src: dict):
    """Return [{id, title, url, date}] from a list page."""
    p = _Links()
    p.feed(raw)
    pat = re.compile(src["link_regex"])
    offs = _line_offsets(raw)
    hits, seen = [], set()
    for href, text, (line, col) in p.links:
        href = html.unescape(href)
        m = pat.search(href)
        if not m or not text or m.group(1) in seen:
            continue
        seen.add(m.group(1))
        hits.append((m.group(1), text, href, offs[line - 1] + col))
    items = []
    for i, (iid, text, href, start) in enumerate(hits):
        stop = hits[i + 1][3] if i + 1 < len(hits) else len(raw)
        # date between this link and the next one; if none, the closest date just before it
        d = DATE_RE.search(raw, start, stop)
        if not d:
            prev = hits[i - 1][3] if i else max(0, start - 1500)
            ds = list(DATE_RE.finditer(raw, prev, start))
            d = ds[-1] if ds else None
        items.append({"id": iid, "title": text,
                      "url": urllib.parse.urljoin(src["base"], href), "date": _date(d)})
    return items


def _date(m):
    if not m:
        return None
    try:
        return str(dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3))))
    except ValueError:
        return None


DETAIL_DATE_RE = re.compile(r"(?:등록일|작성일|게시일|배포|보도|입력)\s*[:：]?\s*" + DATE_RE.pattern)


def detail_date(text):
    """Date labelled 등록일/작성일/보도... on the detail page (groups line up with DATE_RE)."""
    return _date(DETAIL_DATE_RE.search(text))


def strip_template(text, template_lines):
    """Drop lines that also appear on the source's list page (menus, footers)."""
    return "\n".join(l for l in text.splitlines() if l.strip() not in template_lines)


def novelty_lines(text: str, limit=3):
    """Sentences that announce something new - most useful for the reviewer."""
    out = []
    for s in re.split(r"(?<=[.!?다])\s+|\n", text):
        if any(k in s for k in ("신종", "새로운 수법", "변종", "최근 확인", "처음")) and 15 < len(s) < 300:
            out.append(s.strip())
        if len(out) >= limit:
            break
    return out


# ------------------------------------------------------------ fetching
def _ssl_context():
    """Use certifi's CA bundle when available (python.org builds on macOS ship without one)."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def safe_url(url):
    """Percent-encode non-ASCII characters (some hrefs contain Korean)."""
    return urllib.parse.quote(url, safe=":/?&=%#+;,@!$'()*[]~")


class Fetcher:
    def __init__(self, fixture_dir=None):
        self.fixture, self.robots, self.last = fixture_dir, {}, 0.0
        self.ctx = _ssl_context()

    def allowed(self, url):
        if self.fixture:
            return True
        host = urllib.parse.urlsplit(url)
        key = f"{host.scheme}://{host.netloc}"
        if key not in self.robots:
            rp = urllib.robotparser.RobotFileParser(key + "/robots.txt")
            try:
                req = urllib.request.Request(key + "/robots.txt", headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=20, context=self.ctx) as r:
                    rp.parse(r.read().decode("utf-8", errors="replace").splitlines())
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    rp.parse([])            # no robots.txt: everything allowed
                else:
                    rp.disallow_all = True  # 401/403 on robots.txt: treat as "keep out"
            except Exception:
                rp = None  # robots unreachable -> treat as allowed, but stay polite
            self.robots[key] = rp
        rp = self.robots[key]
        return rp is None or rp.can_fetch(UA, url)

    def get(self, url, fixture_name=None):
        if self.fixture:
            path = os.path.join(self.fixture, fixture_name)
            if not os.path.exists(path):
                return None
            with open(path, encoding="utf-8") as fh:
                return fh.read()
        url = safe_url(url)
        if not self.allowed(url):
            raise PermissionError(f"robots.txt disallows {url}")
        wait = DELAY - (time.time() - self.last)
        if wait > 0:
            time.sleep(wait)
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "ko,en"})
        with urllib.request.urlopen(req, timeout=20, context=self.ctx) as r:
            self.last = time.time()
            body = r.read()
            charset = r.headers.get_content_charset() or "utf-8"
        return body.decode(charset, errors="replace")


# ------------------------------------------------------------ main
def load_json(path, default):
    if not os.path.exists(path):
        return default
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _append(item):
    with open(INBOX, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(item, ensure_ascii=False) + "\n")


def _save_seen(seen):
    tmp = SEEN + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(sorted(seen), fh, ensure_ascii=False, indent=0)
    os.replace(tmp, SEEN)


def run(pages=2, fixture=None, only=None, log=print):
    cfg = load_json(os.path.join(ROOT, "scamcast", "sources.json"), {})
    seen = set(load_json(SEEN, []))
    tried = set()
    known_titles = set()
    if os.path.exists(INBOX):
        with open(INBOX, encoding="utf-8") as fh:
            known_titles = {title_key(json.loads(l)["title"]) for l in fh if l.strip()}
    f = Fetcher(fixture)
    new_items, report = [], {}
    for src in cfg["sources"]:
        if only and src["id"] not in only:
            continue
        errors, n_list, n_alert, last_ids = 0, 0, 0, None
        if not src.get("enabled", True):
            report[src["id"]] = {"skipped": src.get("why_disabled", "disabled")}
            continue
        for page in range(1, pages + 1):
            log(f"[{src['id']}] page {page}/{pages} ...")
            url = src["list_url"].format(page=page)
            try:
                raw = f.get(url, f"{src['id']}_list.html" if page == 1 else f"{src['id']}_list{page}.html")
            except Exception as e:  # network, robots, HTTP errors
                errors += 1
                log(f"[{src['id']}] list p{page}: {e}")
                if errors >= 3:
                    break
                continue
            if raw is None:
                break
            items = parse_list(raw, src)
            ids = [it["id"] for it in items]
            if ids and ids == last_ids:
                log(f"[{src['id']}] page {page} repeats page {page - 1}; pagination parameter not honoured")
                break
            last_ids = ids
            template = {l.strip() for l in page_text(raw).splitlines() if l.strip()}
            n_list += len(items)
            for it in items:
                uid = f"{src['id']}:{it['id']}"
                alert = is_alert(it["title"])
                measure = not alert and is_countermeasure(it["title"])
                if uid in seen or uid in tried or not (alert or measure):
                    continue
                tried.add(uid)
                try:
                    detail = f.get(it["url"], f"{src['id']}_{it['id']}.html")
                except Exception as e:
                    errors += 1
                    log(f"[{src['id']}] detail {it['id']}: {e}")
                    continue
                text = strip_template(page_text(detail), template) if detail else ""
                sugg = suggest(it["title"] + "\n" + text)
                in_title = suggest(it["title"])
                new_items.append({
                    "uid": uid, "org": src["org"], "source": src["id"],
                    "date": it["date"] or detail_date(text),
                    "title": it["title"], "url": it["url"],
                    "suggested_parts": sorted(sugg),
                    "strong_parts": sorted(p for p in sugg if p in in_title or len(sugg[p]) >= 2),
                    "evidence": {p: v[:3] for p, v in sugg.items()},
                    "novelty_lines": novelty_lines(text),
                    "fetched": str(dt.date.today()),
                    "status": "pending",
                    "kind": "alert" if alert else "countermeasure",
                })
                if measure:
                    title_pts = control_points(it["title"])
                    body_pts = control_points(text)
                    new_items[-1]["suggested_points"] = sorted(set(title_pts) | {p for p, w in body_pts.items() if len(w) >= 2})
                    new_items[-1]["point_evidence"] = {p: w[:4] for p, w in body_pts.items()}
                    new_items[-1]["title_points"] = sorted(title_pts)
                tk = title_key(it["title"])
                if tk in known_titles:   # same alert already queued from another source
                    new_items[-1]["status"] = "duplicate"
                known_titles.add(tk)
                seen.add(uid)
                n_alert += 1
                _append(new_items[-1])   # saved immediately: Ctrl-C loses nothing
                _save_seen(seen)
                log(f"  + {new_items[-1]['date']} {it['title'][:60]}")
        report[src["id"]] = {"listed": n_list, "new_alerts": n_alert, "errors": errors}
    _save_seen(seen)
    log(json.dumps(report, ensure_ascii=False))
    return new_items, report


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pages", type=int, default=2)
    ap.add_argument("--fixture")
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    items, _ = run(a.pages, a.fixture, a.only, log=lambda m: print(m, flush=True))
    print(f"Done: {len(items)} new item(s) in data/inbox.jsonl. Next: python3 scamcast/review.py list")
