"""Offline tests for ingestion and review. Run: python3 -m unittest discover tests"""
import csv
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scamcast import ingest, review  # noqa: E402
from scamcast.lexicon import is_alert, suggest  # noqa: E402


class TestLexicon(unittest.TestCase):
    def test_filter(self):
        self.assertTrue(is_alert("공공기관 사칭 큐싱 소비자경보 발령"))
        self.assertFalse(is_alert("단일종목 레버리지 ETF 관련 소비자경보 발령"))
        self.assertFalse(is_alert("제2차 금융발전심의회 개최"))
        # 수사기관 contains 사기 but is not about fraud
        self.assertFalse(is_alert("가상자산시장 시세조종 혐의자 수사기관 통보"))
        self.assertTrue(is_alert("나만 아는 꿀알바가 아닌 팀미션사기입니다"))
        # real titles seen on 2026-12-07
        self.assertTrue(is_alert("풍성해야 할 한가위, '가짜 투자'에 눈물 흘리지 않으려면"))
        self.assertTrue(is_alert("고수익 아르바이트와 통장매매의 유혹! 나도 모르게 금융사기 범죄자가 될 수 있습니다!"))
        self.assertTrue(is_alert("“시청 김주무관인데요, 무전기를 대리구매 해주시면” ☞ 공무원의 달콤한 대"))
        self.assertFalse(is_alert("단일종목 레버리지·인버스 상품 관련 소비자경보 발령"))
        self.assertFalse(is_alert("‘보이스피싱 근절 종합대책’ 1년, 발생건수 40%·피해액 43% 감소 성과"))
        self.assertFalse(is_alert("자동차 보험사기, 이렇게 예방하세요"))
        self.assertFalse(is_alert("2026년 3분기 자산운용회사 영업실적(잠정)"))

    def test_suggest(self):
        s = suggest("상품권을 사면 대출이 된다며 체크카드를 넘기게 한 뒤 대포통장으로 사용")
        for p in ("money:gift_card", "pretext:loan", "money:mule_account"):
            self.assertIn(p, s)


class TestPipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        shutil.copy(os.path.join(ROOT, "data", "alerts.csv"), os.path.join(self.tmp, "alerts.csv"))
        self._paths = (ingest.INBOX, ingest.SEEN, review.INBOX, review.ALERTS)
        ingest.INBOX = review.INBOX = os.path.join(self.tmp, "inbox.jsonl")
        ingest.SEEN = os.path.join(self.tmp, "seen.json")
        review.ALERTS = os.path.join(self.tmp, "alerts.csv")

    def tearDown(self):
        ingest.INBOX, ingest.SEEN, review.INBOX, review.ALERTS = self._paths
        shutil.rmtree(self.tmp)

    def ingest(self):
        return ingest.run(pages=2, fixture=os.path.join(HERE, "fixtures"), log=lambda *a: None)

    def test_ingest_filters_and_suggests(self):
        items, report = self.ingest()
        titles = [i["title"] for i in items]
        self.assertEqual(len(items), 2, titles)               # ETF, meeting, police chief dropped
        self.assertEqual(report["kisa_press"], {"skipped": report["kisa_press"]["skipped"]})  # robots: disabled
        q = next(i for i in items if "큐싱" in i["title"])
        self.assertEqual(q["date"], "2026-12-04")
        self.assertEqual(q["url"], "https://www.fsc.go.kr/no010101/88100?srchCtgry=&curPage=&srchKey=")
        for p in ("tool:qr_code", "pretext:public_fine", "tool:remote_app", "target:elderly"):
            self.assertIn(p, q["suggested_parts"])
        self.assertIn("tool:qr_code", q["strong_parts"])
        self.assertTrue(any("신종" in l for l in q["novelty_lines"]))
        k = next(i for i in items if i["org"] == "Police")
        self.assertEqual(k["date"], "2026-12-05")              # dotted date format
        self.assertIn("pretext:job", k["strong_parts"])
        self.assertIn("money:crypto", k["suggested_parts"])
        self.assertIn("팀미션", k["title"])
        self.assertEqual(report["police_koreakr"]["listed"], 2)  # repeated page 2 detected, not re-counted
        # nav/footer/script text must not leak into suggestions
        self.assertNotIn("pretext:investment", q["suggested_parts"])

    def test_idempotent(self):
        self.ingest()
        items, _ = self.ingest()
        self.assertEqual(items, [])

    def test_review_accept_reject(self):
        expected_id = review.next_id()   # depends on how many alerts are in data/alerts.csv
        self.ingest()
        out = io.StringIO()
        with redirect_stdout(out):
            review.main(["list"])
        self.assertIn("큐싱", out.getvalue())
        # new part must be confirmed; 'n' aborts without writing
        with self.assertRaises(SystemExit):
            review.main(["accept", "0", "--parts", "tool:qr_code", "pretext:public_fine"], confirm=lambda _: "n")
        rows = list(csv.DictReader(open(review.ALERTS, encoding="utf-8")))
        self.assertFalse(any("큐싱" in r["title"] for r in rows))
        with redirect_stdout(io.StringIO()):
            review.main(["accept", "0", "--parts", "tool:qr_code", "pretext:public_fine", "target:elderly"],
                        confirm=lambda _: "y")
        rows = list(csv.DictReader(open(review.ALERTS, encoding="utf-8")))
        last = rows[-1]
        self.assertEqual(last["id"], expected_id)
        self.assertEqual(last["parts"], "pretext:public_fine|target:elderly|tool:qr_code")
        with redirect_stdout(io.StringIO()):
            review.main(["refilter"])
            review.main(["reject", "0", "--reason", "test"])
            review.main(["list"])
        statuses = [json.loads(l)["status"] for l in open(review.INBOX, encoding="utf-8")]
        self.assertEqual(sorted(statuses), ["accepted", "rejected"])

    def test_bad_part_rejected(self):
        self.ingest()
        with self.assertRaises(SystemExit):
            review.main(["accept", "0", "--parts", "tol:qr_code"], confirm=lambda _: "y")


if __name__ == "__main__":
    unittest.main()


class TestHelpers(unittest.TestCase):
    def test_safe_url(self):
        u = ingest.safe_url("https://www.korea.kr/news/policyNewsView.do?newsId=1&call_from=경찰청")
        u.encode("ascii")  # must not raise
        self.assertIn("newsId=1&call_from=%EA%B2%BD", u)

    def test_detail_date(self):
        self.assertEqual(ingest.detail_date("제목\n등록일 : 2026.12.05\n본문"), "2026-12-05")
        self.assertIsNone(ingest.detail_date("날짜 없음"))

    def test_strip_template(self):
        self.assertEqual(ingest.strip_template("메뉴\n본문 내용\n푸터", {"메뉴", "푸터"}), "본문 내용")


class TestAutoReview(unittest.TestCase):
    def setUp(self):
        from scamcast import autoreview
        self.ar = autoreview
        self.tmp = tempfile.mkdtemp()
        shutil.copy(os.path.join(ROOT, "data", "alerts.csv"), os.path.join(self.tmp, "alerts.csv"))
        self._paths = (review.INBOX, review.ALERTS, autoreview.LOG, autoreview.NEEDED)
        review.INBOX = os.path.join(self.tmp, "inbox.jsonl")
        review.ALERTS = os.path.join(self.tmp, "alerts.csv")
        autoreview.LOG = os.path.join(self.tmp, "log.jsonl")
        autoreview.NEEDED = os.path.join(self.tmp, "needed.md")

    def tearDown(self):
        review.INBOX, review.ALERTS, self.ar.LOG, self.ar.NEEDED = self._paths
        shutil.rmtree(self.tmp)

    def item(self, uid, title, strong, evidence=None, novelty=(), date="2027-03-02"):
        return {"uid": uid, "org": "FSS", "source": "fss_alerts", "date": date, "title": title,
                "url": "https://example.org/" + uid, "suggested_parts": strong, "strong_parts": strong,
                "evidence": evidence or {p: ["x"] for p in strong}, "novelty_lines": list(novelty),
                "status": "pending"}

    def test_decisions(self):
        items = [
            self.item("a", "상품권을 사면 대출이 된다? 100% 보이스피싱입니다", ["pretext:loan", "money:gift_card"]),
            self.item("b", "QR 큐싱 주의하세요", ["tool:qr_code", "pretext:public_fine"]),          # new part
            self.item("c", "가짜 앱 조심하세요", ["pretext:investment"], novelty=["최근 신종 수법이 확인"]),
            self.item("d", "보이스피싱 주의", ["channel:sms", "channel:call"]),                       # no core part
            self.item("e", "신종피싱 사기에 유의하세요", ["pretext:loan"], novelty=["신종피싱 의심계좌 거래정지제도"],
                      date="2027-05-20"),   # far from "a", so not a near-duplicate
        ]
        review.save_inbox(items)
        with redirect_stdout(io.StringIO()):
            self.ar.run()
        out = {i["uid"]: i for i in review.load_inbox()}
        self.assertEqual(out["a"]["status"], "accepted")
        self.assertEqual(out["a"]["reviewer"], "auto")
        self.assertEqual(out["b"]["status"], "pending")      # held: would add a new technique
        self.assertEqual(out["c"]["status"], "pending")      # held: calls itself new
        self.assertEqual(out["d"]["status"], "pending")      # held: no lure/money part
        self.assertEqual(out["e"]["status"], "accepted")     # 신종피싱 boilerplate is not "new"
        rows = list(csv.DictReader(open(review.ALERTS, encoding="utf-8")))
        auto = [r for r in rows if r["note"].startswith("AUTO")]
        self.assertEqual(len(auto), 2)
        self.assertIn("money:gift_card", auto[0]["parts"])
        with open(self.ar.NEEDED, encoding="utf-8") as f:
            needed = f.read()
        self.assertIn("QR", needed)
        self.assertIn("new part", needed)
        with open(self.ar.LOG, encoding="utf-8") as f:
            self.assertEqual(len(f.readlines()), 5)

    def test_dry_run_changes_nothing(self):
        review.save_inbox([self.item("a", "상품권 보이스피싱입니다", ["pretext:loan", "money:gift_card"])])
        before = open(review.ALERTS, encoding="utf-8").read()
        with redirect_stdout(io.StringIO()):
            self.ar.run(dry_run=True)
        self.assertEqual(open(review.ALERTS, encoding="utf-8").read(), before)
        self.assertEqual(review.load_inbox()[0]["status"], "pending")


class TestNearDuplicate(unittest.TestCase):
    def test_same_week_same_lure_is_held(self):
        import datetime as dt
        from scamcast import autoreview
        it = {"title": "대출 사기 주의하세요", "date": "2027-03-05", "strong_parts": ["pretext:loan"],
              "evidence": {}, "novelty_lines": []}
        recent = [{"id": "A99", "date": dt.date(2027, 3, 2), "parts": {"pretext:loan"}}]
        d, _, why = autoreview.decide(it, {"pretext:loan", "target:general"}, set(), recent)
        self.assertEqual(d, "hold")
        self.assertIn("A99", why[0])


class TestCountermeasures(unittest.TestCase):
    def setUp(self):
        from scamcast import autoreview
        self.ar = autoreview
        self.tmp = tempfile.mkdtemp()
        for f in ("alerts.csv", "countermeasures.csv"):
            shutil.copy(os.path.join(ROOT, "data", f), os.path.join(self.tmp, f))
        self._paths = (review.INBOX, review.ALERTS, review.CMS, autoreview.LOG, autoreview.NEEDED)
        review.INBOX = os.path.join(self.tmp, "inbox.jsonl")
        review.ALERTS = os.path.join(self.tmp, "alerts.csv")
        review.CMS = os.path.join(self.tmp, "countermeasures.csv")
        autoreview.LOG = os.path.join(self.tmp, "log.jsonl")
        autoreview.NEEDED = os.path.join(self.tmp, "needed.md")

    def tearDown(self):
        review.INBOX, review.ALERTS, review.CMS, self.ar.LOG, self.ar.NEEDED = self._paths
        shutil.rmtree(self.tmp)

    def test_classifier(self):
        from scamcast.lexicon import control_points, is_countermeasure
        self.assertTrue(is_countermeasure("보이스피싱 의심 금융·통신·수사정보, ASAP 통해 본격적으로 공유됩니다"))
        self.assertTrue(is_countermeasure("휴대폰 개통 시 안면인증 의무화…대포폰 차단"))
        self.assertFalse(is_countermeasure("‘보이스피싱 근절 종합대책’ 1년, 발생건수 40% 감소 성과"))
        self.assertFalse(is_countermeasure("추석 명절 전후 보이스피싱 피해에 주의하세요!"))
        self.assertFalse(is_countermeasure("AI 금융사기 대응역량 강화를 위한 2026 세계투자자주간 개최"))
        self.assertEqual(sorted(control_points("휴대폰 개통 시 안면인증 의무화")), ["phone_identity"])

    def item(self, uid, title, title_points, date="2027-03-02"):
        return {"uid": uid, "org": "FSC", "source": "fsc_press", "date": date, "title": title,
                "url": "https://example.org/" + uid, "kind": "countermeasure", "status": "pending",
                "title_points": title_points, "suggested_points": title_points}

    def test_auto_and_hold(self):
        review.save_inbox([
            self.item("a", "휴대폰 개통 안면인증 의무화로 대포폰 차단", ["phone_identity"]),
            self.item("b", "계좌 지급정지·번호 차단 동시 시행", ["bank_rails", "phone_identity"], "2027-05-01"),
        ])
        with redirect_stdout(io.StringIO()):
            self.ar.run()
        out = {i["uid"]: i for i in review.load_inbox()}
        self.assertEqual(out["a"]["status"], "accepted")
        self.assertEqual(out["b"]["status"], "pending")       # two routes named -> person decides
        rows = list(csv.DictReader(open(review.CMS, encoding="utf-8")))
        self.assertEqual(rows[-1]["control_points"], "phone_identity")
        self.assertTrue(rows[-1]["note"].startswith("AUTO"))
        self.assertIn("CRACKDOWN", open(self.ar.NEEDED, encoding="utf-8").read())
        # the model still loads countermeasures with the new column
        from scamcast import model
        old = model.DATA
        try:
            model.DATA = self.tmp
            shutil.copy(os.path.join(ROOT, "data", "context_events.csv"), self.tmp)
            shutil.copy(os.path.join(ROOT, "data", "foreign_techniques.csv"), self.tmp)
            _, _, cms, _ = model.load_data()
            self.assertEqual(cms[-1]["points"], ["phone_identity"])
        finally:
            model.DATA = old

    def test_human_accept_with_points(self):
        review.save_inbox([self.item("b", "계좌 지급정지·번호 차단 동시 시행", ["bank_rails", "phone_identity"])])
        with redirect_stdout(io.StringIO()):
            review.main(["accept", "0", "--points", "bank_rails"])
        rows = list(csv.DictReader(open(review.CMS, encoding="utf-8")))
        self.assertEqual(rows[-1]["control_points"], "bank_rails")
        self.assertTrue(rows[-1]["note"].startswith("HUMAN"))
