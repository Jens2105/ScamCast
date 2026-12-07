"""Korean keyword -> part suggestions.

Suggestions only: a person confirms parts in review.py before anything is
added to data/alerts.csv. Keep entries short and specific; order does not matter.
"""
import re

LEXICON = {
    # pretext
    "pretext:institution": ["검찰", "검사 사칭", "수사관", "금융감독원 직원", "금감원 직원", "경찰 사칭", "기관사칭", "공소청"],
    "pretext:loan": ["대출", "대환대출", "저금리", "신용점수", "한도"],
    "pretext:payout": ["지원금", "소비쿠폰", "환급", "캐시백", "재난지원", "민생회복"],
    "pretext:incident_compensation": ["유출", "피해보상", "보상금", "해킹 사고", "오지급", "침해사고"],
    "pretext:system_outage": ["장애", "화재", "전산 마비", "서비스 중단"],
    "pretext:investment": ["리딩방", "투자", "주식", "고수익", "원금 보장", "비상장"],
    "pretext:family_acquaintance": ["자녀 사칭", "지인 사칭", "엄마", "아빠", "메신저피싱"],
    "pretext:wedding_funeral": ["청첩장", "부고", "결혼"],
    "pretext:public_fine": ["과태료", "범칙금", "벌금", "교통법규"],
    "pretext:delivery_parcel": ["택배", "배송 조회", "주소 확인"],
    "pretext:card_delivery": ["카드 배송", "카드배송", "배송원", "집배원", "등기"],
    "pretext:card_misuse": ["부정사용", "카드 발급", "해외 결제"],
    "pretext:tax_refund": ["연말정산", "세금 환급", "국세청"],
    "pretext:job": ["채용", "구인", "구직", "아르바이트", "부업", "알바", "팀미션", "미션"],
    "pretext:kidnapping": ["납치"],
    "pretext:local_official": ["주민센터", "세무서", "대사관", "구청", "동사무소"],
    "pretext:shopping": ["쇼핑몰", "명절 선물"],
    "pretext:recovery": ["피해금 회수", "피해 복구", "회수해"],
    "pretext:romance": ["로맨스", "연인"],
    "pretext:utility": ["가스 요금", "전기 요금", "공급 중단"],
    # channel
    "channel:sms": ["문자", "스미싱", "SMS"],
    "channel:call": ["전화", "통화"],
    "channel:messenger": ["카카오톡", "메신저", "텔레그램", "오픈채팅"],
    "channel:email": ["이메일", "e메일", "메일"],
    "channel:job_site": ["구인구직", "채용 사이트", "구직 사이트"],
    "channel:secondhand_market": ["중고거래", "직거래", "당근마켓", "중고 마켓"],
    "channel:sns_ad": ["SNS 광고", "유튜브 광고", "인스타그램"],
    # tool
    "tool:malicious_app": ["악성앱", "악성 앱", "앱 설치"],
    "tool:remote_app": ["원격제어", "원격 제어"],
    "tool:fake_site": ["URL", "인터넷주소", "피싱사이트", "가짜 사이트", "가짜 앱", "가짜 주식거래 앱"],
    "tool:deepfake": ["딥페이크", "음성 복제", "목소리 복제", "합성 영상"],
    "tool:ai_persona": ["AI 전문가", "인공지능", "AI가 만든"],
    "tool:bait_document": ["구속영장", "가짜 문서", "공문", "미끼문서"],
    "tool:secure_messenger": ["보안 메신저", "시그널", "텔레그램 설치"],
    "tool:old_phone": ["공기계", "안전폰", "새 휴대폰"],
    "tool:account_takeover": ["계정 탈취", "계정탈취", "도용된 계정"],
    "tool:esim_swap": ["eSIM", "이심", "유심 교체", "유심"],
    "tool:qr_code": ["QR", "큐싱"],
    # control
    "control:self_confinement": ["셀프감금", "셀프 감금", "모텔", "숙박업소", "오피스텔"],
    "control:victim_calls": ["직접 전화", "안내받은 번호", "가짜 고객센터", "전화를 걸게"],
    "control:secrecy": ["알리지 말", "비밀", "누구에게도"],
    # money
    "money:transfer": ["이체", "송금"],
    "money:cash_handoff": ["현금 전달", "현금 수거", "수거책", "현금을 인출"],
    "money:crypto": ["가상자산", "코인", "비트코인", "USDT"],
    "money:gold": ["금 거래", "금 직거래", "골드바", "순금"],
    "money:gift_card": ["상품권"],
    "money:virtual_account": ["가상계좌"],
    "money:mule_account": ["대포통장", "통장 대여", "계좌 대여", "체크카드를 넘"],
    "money:mortgage_loan": ["주택담보대출"],
    "money:crypto_atm": ["코인 ATM", "가상자산 ATM"],
    # target
    "target:elderly": ["고령층", "어르신", "노인", "60대", "70대"],
    "target:youth": ["청년", "20대", "2030", "대학생"],
    "target:small_business": ["소상공인", "자영업자"],
    "target:investors": ["투자자"],
    "target:low_credit": ["저신용", "서민"],
    "target:job_seekers": ["구직자"],
    "target:parents": ["부모", "학부모"],
    "target:foreigners": ["외국인"],
}

# A title is a scam alert when it has a scam word AND a warning cue, and none of the
# excluded words (policy, statistics, enforcement, product and insurance notices).
SCAM_TERMS = ["보이스피싱", "피싱", "스미싱", "큐싱", "사칭", "대포통장", "통장매매", "변작",
              "전기통신금융사기", "금융사기", "가짜"]
FRAUD_RE = re.compile(r"(?<!수)(?<!보험)사기(?![관업])")   # 사기, but not 수사기관 / 보험사기
CUES = ["주의", "조심", "유의", "경보", "입니다", "않으려면", "될 수 있습니다", "☞", "!", "?"]
EXCLUDE_TERMS = ["ETF", "레버리지", "인버스", "공시", "시세조종", "불공정거래", "정례회의", "의결",
                 "보험사기", "협의회", "간담회", "개최", "성과", "검거", "MOU", "단속", "제재",
                 "도입", "공유됩니다", "돌려받을", "시행", "업무협약", "교육", "특강"]


def suggest(text: str):
    """Return {part: [matched keywords]} for a block of Korean text."""
    found = {}
    low = text.lower()
    for part, words in LEXICON.items():
        hits = [w for w in words if w.lower() in low]
        if hits:
            found[part] = hits
    return found


def is_alert(title: str, loose: bool = False) -> bool:
    scam = any(t in title for t in SCAM_TERMS) or FRAUD_RE.search(title)
    cue = any(c in title for c in CUES)
    fsc_alert_style = "☞" in title   # FSC/FSS consumer alerts use "quote ☞ explanation" titles
    return (bool(scam) and cue or fsc_alert_style) and not any(t in title for t in EXCLUDE_TERMS)


def title_key(title: str) -> str:
    """Normalised title for duplicate detection (same alert posted by FSC and FSS)."""
    return re.sub(r"[^0-9A-Za-z가-힣]", "", title)[:24]


# ---------------------------------------------------------------- countermeasures
# A crackdown announcement: a scam word + a policy word, and not a results/meeting/education notice.
CM_SCAM = ["보이스피싱", "피싱", "스미싱", "대포통장", "대포폰", "변작", "심박스", "전기통신금융사기",
           "통신사기", "명의도용", "금융사기"]
CM_CUES = ["시행", "도입", "개정", "대책", "의무화", "금지", "차단", "공유", "출범", "강화", "막는다",
           "돌려받을", "정지", "본격"]
CM_EXCLUDE = ["성과", "검거", "간담회", "교육", "특강", "보험사기", "주의하세요", "조심", "유의",
              "공모전", "시상식", "채용", "주간"]
# Which control point a measure hardens (see BYPASS in model.py).
POINT_WORDS = {
    # Words for measures that make a route HARDER to use. Victim refunds/compensation are not
    # listed on purpose: they help victims after the fact but don't block anything.
    "bank_rails": ["계좌", "지급정지", "대포통장", "이상거래", "FDS", "의심거래", "정보공유", "ASAP",
                   "카드결제"],
    "phone_identity": ["개통", "대포폰", "안면인증", "본인확인", "심박스", "변작", "발신번호", "가입제한",
                       "알뜰폰", "번호 차단", "번호차단", "휴대폰 개통", "휴대전화"],
    "sms_channel": ["미끼문자", "대량문자", "문자 차단", "스팸", "문자중계"],
    "app_install": ["악성앱", "악성 앱", "앱 설치", "단말기"],
}


def is_countermeasure(title: str) -> bool:
    scam = any(t in title for t in CM_SCAM)
    cue = any(c in title for c in CM_CUES)
    return scam and cue and not any(x in title for x in CM_EXCLUDE)


def control_points(text: str):
    """{point: [matched words]} for a block of Korean text."""
    out = {}
    for point, words in POINT_WORDS.items():
        hits = [w for w in words if w in text]
        if hits:
            out[point] = hits
    return out
