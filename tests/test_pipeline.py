import asyncio
import os
from pathlib import Path

os.environ.update({"LLM_PROVIDER": "rule", "ENABLE_LIVE_CRAWL": "false", "ENABLE_RDAP": "false",
                   "VIRUSTOTAL_API_KEY": "", "IMAGE_BACKEND": "svg"})

from fastapi.testclient import TestClient  # noqa: E402

from app.analyzers.auth_checks import check_email_auth  # noqa: E402
from app.analyzers.email_parser import parse_email  # noqa: E402
from app.analyzers.url_features import analyze_url  # noqa: E402
from app.main import app  # noqa: E402
from app.pipeline import analyze  # noqa: E402
from app.reasoning.llm_reporter import _extract_json  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def raw(name):
    return (SAMPLES / name).read_bytes()


def test_parse_bank_phish():
    p = parse_email(raw("01_bank_login_phish.eml"))
    assert p["from_domain"] == "globaltrust-secure.top"
    assert p["reply_to_domain"] == "mail-collector.xyz"
    assert any("secure-verify.top" in u for u in p["urls"])
    assert p["link_mismatches"], "顯示網址與實際網址不符應被偵測"
    assert "urgency" in p["content_signals"]


def test_auth_results_header():
    r = raw("01_bank_login_phish.eml")
    auth = check_email_auth(parse_email(r), r)
    assert [auth[k]["result"] for k in ("spf", "dkim", "dmarc")] == ["fail", "fail", "fail"]
    legit = raw("04_legit_newsletter.eml")
    auth = check_email_auth(parse_email(legit), legit)
    assert all(auth[k]["passed"] for k in ("spf", "dkim", "dmarc"))


def test_attachment_detected():
    p = parse_email(raw("03_delivery_attachment.eml"))
    assert p["attachments"] and p["attachments"][0]["dangerous"]


def test_url_features():
    f = analyze_url("http://192.168.1.5/paypal/login")
    keys = {x["key"] for x in f["findings"]}
    assert {"ip_host", "no_https"} <= keys
    f = analyze_url("https://bit.ly/abc")
    assert "shortener" in {x["key"] for x in f["findings"]}


def test_pipeline_levels():
    hi = asyncio.run(analyze(raw_email=raw("01_bank_login_phish.eml")))
    lo = asyncio.run(analyze(raw_email=raw("04_legit_newsletter.eml")))
    assert hi["report"]["risk_level"] == "高" and hi["report"]["attack_type"] == "bank_login"
    assert lo["report"]["risk_level"] == "低"
    assert hi["visual"]["card_url"].endswith(".svg")
    prize = asyncio.run(analyze(raw_email=raw("02_prize_scam.eml"), generate_image=False))
    assert prize["report"]["attack_type"] == "prize_scam"


def test_extract_json_from_fenced():
    assert _extract_json('好的：\n```json\n{"a": 1}\n```')["a"] == 1


def test_api_endpoints():
    c = TestClient(app)
    assert c.get("/api/status").status_code == 200
    r = c.post("/api/analyze/url", json={"url": "http://secure-login.bank-verify.top/x", "crawl": False})
    assert r.status_code == 200 and r.json()["report"]["risk_level"] in ("中", "高")
    r = c.post("/api/analyze/email", files={"file": ("a.eml", raw("02_prize_scam.eml"))}, data={"crawl": "false"})
    assert r.status_code == 200
    r = c.post("/api/analyze/sample", data={"name": "../.env", "group": "示範"})
    assert r.status_code == 404


def test_unwrap_safelinks():
    from app.analyzers.email_parser import unwrap_url

    wrapped = ("https://na01.safelinks.protection.outlook.com/?url=https%3A%2F%2Feshort.net%2FKiWQa"
               "&data=05%7C02&reserved=0")
    assert unwrap_url(wrapped) == "https://eshort.net/KiWQa"
    assert unwrap_url("https://www.google.com/url?q=https://evil.example/x") == "https://evil.example/x"
    assert unwrap_url("https://example.com/a") == "https://example.com/a"


def test_scenarios_classified():
    cases = {"06_crypto_airdrop.eml": "crypto_scam", "07_ceo_wire_transfer.eml": "invoice_fraud",
             "05_account_suspension.eml": "credential_phish"}
    for name, attack in cases.items():
        r = asyncio.run(analyze(raw_email=raw(name), crawl_enabled=False, generate_image=False, save=False))
        assert r["rule_engine"]["attack_type"] == attack, name
        assert r["rule_engine"]["risk_level"] in ("中", "高"), name


def test_legit_lookalikes_not_flagged():
    # 真的密碼重設信、訂單確認、學校公告：含「密碼」「付款」等字眼，但驗證通過且連到自家網域
    for name in ("09_legit_password_reset.eml", "10_legit_order_confirmation.eml", "11_legit_school_notice.eml"):
        r = asyncio.run(analyze(raw_email=raw(name), crawl_enabled=False, generate_image=False, save=False))
        assert r["rule_engine"]["risk_level"] == "低", name


def test_image_bait_matches_attack_type():
    """圖文對應：LLM 選了不符合攻擊類型的誘餌時要被換掉；低風險一律畫受保護的信封。"""
    from app.visual.prompt_builder import ALLOWED, BAITS, build_image_prompt

    for at, baits in ALLOWED.items():
        assert all(b in BAITS for b in baits)
    ok = build_image_prompt({"attack_type": "prize_scam", "risk_level": "高", "visual_elements": {"bait": "smartphone"}})
    assert ok["bait"] == "smartphone" and ok["subject_source"] == "llm" and "fishing hook" in ok["prompt"]
    bad = build_image_prompt({"attack_type": "bank_login", "risk_level": "高", "visual_elements": {"bait": "gift_box"}})
    assert bad["bait"] == "piggy_bank" and bad["subject_source"].startswith("preset")
    low = build_image_prompt({"attack_type": "bank_login", "risk_level": "低", "visual_elements": {"bait": "piggy_bank"}})
    assert low["bait"] == "safe_envelope" and "green" in low["prompt"]


def test_flux_scene_cleanup():
    """FLUX 畫面描述：只留一個 1–3 字的大寫標籤，刪掉網址、金額與多餘的文字。"""
    from app.visual.prompt_builder import _clean_scene, build_image_prompt

    out = _clean_scene('An envelope titled "Tax Refund Notice" on a desk, a hook over a tinyurl.com link, '
                       'a note that says Pay NT$99 now, and a stack of NT$ bills')
    assert '"TAX REFUND NOTICE"' in out and out.count('"') == 2
    assert "tinyurl" not in out and "99" not in out and "Pay" not in out
    assert _clean_scene("a box stamped with 2,500 USDT Airdrop lies open").count('"USDT AIRDROP"') == 1
    rep = {"attack_type": "delivery_scam", "risk_level": "中",
           "visual_elements": {"bait": "parcel", "scene": "a cardboard parcel box labeled \"DELIVERY FAILED\" sitting on a doorstep"}}
    pr = build_image_prompt(rep, "flux")
    assert pr["subject_source"].startswith("llm_scene") and "fishing hook" in pr["prompt"] and '"' not in pr["prompt"]
    cal = build_image_prompt({**rep, "visual_elements": {"bait": "parcel", "scene": "a parcel box with a red X sticker, a calendar with dates beside it"}}, "flux")
    assert "calendar" not in cal["prompt"] and "red X sticker" in cal["prompt"]
    short = build_image_prompt({**rep, "visual_elements": {"bait": "parcel", "scene": "a parcel"}}, "flux")
    assert short["subject_source"].startswith("誘餌模板")


def test_visual_brief_cleanup_and_composition():
    """V7 圖像企劃：欄位逐一清理（替換而不是整段丟掉）、依構圖組合、去重與物件數量上限。"""
    from app.visual.visual_brief import clean_prop, compose_from_brief

    # 會畫出亂碼的東西 → 換成意思相近、畫得出來的道具
    assert clean_prop("a tax refund notice")[0] == "a sealed envelope with a red wax seal"
    assert clean_prop("a login page on a laptop")[0] == "a smartphone with a blank glowing screen"
    assert clean_prop("a desk calendar")[0] == "an hourglass with red sand running out"
    # 品牌、數字、帶字子句清掉；人物在冒充對象欄位換成空椅子，其他欄位直接不畫
    assert clean_prop("a black iPhone 17 Pro")[0] == "a black smartphone"
    assert clean_prop("a gold coin pile with a tag showing three thousand")[0] == "a gold coin pile"
    assert clean_prop("a stern boss", "disguise")[0] == "an empty black executive leather chair"
    assert clean_prop("a smiling bank clerk", "lure")[0] == ""
    assert clean_prop("an empty black executive leather chair")[0] == "an empty black executive leather chair"

    phish = compose_from_brief({"lure": "a cardboard parcel box", "disguise": "a small orange delivery truck",
                                "pressure": "an hourglass", "target": "a blue credit card with a gold chip",
                                "composition": "hook_grabs_target"}, False, "a parcel")
    assert phish["scene"].startswith("a big shiny silver fishing hook")
    assert "delivery truck" in phish["scene"] and "hourglass" not in phish["scene"]   # 物件上限：只留 1 個配角
    assert [e["name"] for e in phish["elements"]][:2] == ["主角", "魚鉤"]

    safe = compose_from_brief({"lure": "a small school building with a bell tower", "disguise": "a miniature school building",
                               "pressure": "an hourglass", "target": "a golden key", "composition": "hooked_lure"}, True, "x")
    assert safe["composition"] == "safe_display" and "hook" not in safe["scene"]
    assert "check mark badge" in safe["scene"] and "shield" not in safe["scene"]    # V10：小打勾徽章取代大盾牌
    assert "hourglass" not in safe["scene"] and "key" not in safe["scene"]
    assert "disguise" in safe["notes"]                                                 # 和主角重複被略過

    # 主角不能用 → 用攻擊類型的備援誘餌，不會整張圖退回模板
    fb = compose_from_brief({"lure": "a hacker in a hoodie", "disguise": "", "pressure": "", "target": "",
                             "composition": "hooked_lure"}, False, "a pink piggy bank")
    assert fb["props"]["lure"] == "a pink piggy bank" and "lure" in fb["notes"]


def test_visual_brief_grab_without_target_falls_back():
    """真實信測試發現的 bug：target 和主角重複被去重後，不能留下「pulling  out of」的空洞。"""
    from app.visual.visual_brief import compose_from_brief

    c = compose_from_brief({"lure": "a red plastic driver license card", "disguise": "", "pressure": "",
                            "target": "a red plastic license card", "composition": "hook_grabs_target"}, False, "x")
    assert c["composition"] == "hooked_lure" and "pulling  out" not in c["scene"] and "hanging from" in c["scene"]


def test_visual_brief_v9_brand_and_cleanup():
    """V9：品牌名只留一次、其他引號文字與金額刪掉；釣魚信一定有魚鉤，正常信換成盾牌。"""
    from app.visual.visual_brief import clean_brand, compose_v9

    assert clean_brand("Fidelity Investments") == "FIDELITY"
    assert clean_brand("Électricité") == ""                    # 超過 9 個字母不寫（FLUX 會拼錯），不截斷
    assert clean_brand("Électr") == "ELECTR"                   # 去掉重音
    assert clean_brand("Example") == ""                        # 範例網域名稱不寫
    assert clean_brand("SCAM") == ""                           # 不寫「詐騙」這類字

    c = compose_v9({"brand_text": "VIVO", "scene_type": "screen",
                    "scene_en": 'A realistic 3D render of a purple smartphone, the screen shows "VIVO" at the top and a big '
                                "warning triangle, the button says 'PAY NOW' and $39.90 is due."}, False)
    assert c["scene"].count('"VIVO"') == 1 and "PAY NOW" not in c["scene"] and "39" not in c["scene"]
    assert "3D render" not in c["scene"] and "hook" in c["scene"]
    assert [e["name"] for e in c["elements"]] == ["畫面", "品牌字", "魚鉤"]
    ph = compose_v9({"brand_text": "UPS", "scene_en": 'a brown parcel box with "UPS" on it, a green shield with a check mark beside it, a silver fishhook above'}, False)
    assert "shield" not in ph["scene"] and "fishhook" in ph["scene"]

    safe = compose_v9({"brand_text": "school", "scene_type": "object",
                       "scene_en": "A small school building with a bell tower, a sealed envelope in front, a silver fishing hook above."}, True)
    assert "hook" not in safe["scene"] and "check mark badge" in safe["scene"] and '"SCHOOL"' in safe["scene"]

    assert compose_v9({"brand_text": "X", "scene_en": "a phone"}, False) is None   # 太短 → 交給備援

    from app.visual.visual_brief import verify_brand
    assert verify_brand("APPLE", "恭喜抽中 iPhone 17，寄件人 prize@lucky-draw.top") == ""   # 信裡沒寫 Apple → 不畫
    assert verify_brand("Ledger", "From: Ledger Support <no-reply@ledgr-update.com>") == "LEDGER"


def test_build_image_prompt_v9_allows_brand_text():
    from app.visual.prompt_builder import build_image_prompt

    report = {"risk_level": "高", "attack_type": "credential_phishing", "visual_elements": {"bait": "bank_card"}}
    p = build_image_prompt(report, "flux", {"mode": "v9", "brand_text": "LEDGER", "scene_type": "object",
                                            "scene_en": 'a matte black hardware wallet with "LEDGER" printed on it, '
                                                        "a silver fishing hook pulling glowing gold coins out of it",
                                            "email_details": ["x"], "story_zh": "y"})
    assert p["allow_text"] is True and '"LEDGER"' in p["prompt"] and "no other text" in p["prompt"]
    assert p["brief"]["brand"] == "LEDGER"


def test_v10_scrub_and_action():
    """V10：釣魚信不畫鎖頭、吊牌與通用建築刪掉、信用卡不畫卡號，魚鉤勾走「這封信要你做的事」。"""
    from app.visual.visual_brief import compose_from_brief, compose_v9

    c = compose_v9({"brand_text": "CLOUD", "scene_type": "screen", "ask_action": "login",
                    "scene_en": 'A smartphone with a solid blue screen showing "CLOUD" above a large glowing padlock icon, '
                                'a small white tag hanging beside it, a tiny house in the background, a blue credit card on the table'},
                   False)
    sc = c["scene"].lower()
    assert "padlock" not in sc and "golden key" in sc                 # 鎖頭 → 騙術圖示（登入＝金鑰匙）
    assert "tag" not in sc and "house" not in sc                      # 吊牌、湊數建築刪掉
    assert "no numbers" in sc and "hook" in sc                        # 信用卡沒卡號；一定有魚鉤
    assert "騙術動作" in [e["name"] for e in c["elements"]]
    bg = compose_v9({"brand_text": "", "scene_type": "object", "ask_action": "none",
                     "scene_en": "A brown parcel box against a dark red background, a delivery truck behind it, sitting on a wooden table"}, True)
    assert "background" not in bg["scene"] and "parcel box" in bg["scene"]   # 背景交給程式
    ln = compose_v9({"brand_text": "", "scene_type": "object", "ask_action": "click_link",
                     "scene_en": "A sleek rendered 55-inch LED television on a pedestal, a silver fishhook snagging a glowing digital link icon in front of it"}, False)
    assert "link icon" not in ln["scene"] and "metal chain" in ln["scene"] and "-inch" not in ln["scene"]

    v7 = compose_from_brief({"lure": "an overflowing mailbox", "disguise": "a small wooden kiosk", "pressure": "",
                             "target": "", "composition": "hooked_lure", "ask_action": "transfer_money"}, False, "x")
    assert v7["composition"] == "hook_grabs_target" and "cash" in v7["scene"] and "kiosk" not in v7["scene"]

    frozen = compose_from_brief({"lure": "a smartphone wrapped in heavy chains with a padlock", "disguise": "", "pressure": "",
                                 "target": "", "composition": "hooked_lure", "ask_action": "login"}, False, "x")
    assert "chains" in frozen["scene"]                                # 纏鐵鍊＝凍結，保留


def test_ocr_penalty_ranks_misspelled_brand_lower():
    from app.visual.image_generator import ocr_penalty

    good = {"brand_score": 1.0, "extra_text": []}
    typo = {"brand_score": 0.94, "extra_text": []}
    junk = {"brand_score": 1.0, "extra_text": ["SHNY TU0", "crol Hut", "Been t0l"]}
    assert ocr_penalty(good, "METAMASK") == 0 < ocr_penalty(junk, "LEDGER") < ocr_penalty(typo, "METAMASK") + 0.1
    assert ocr_penalty(None, "X") == 0


def test_annotation_items_and_render():
    """V10 信件可疑處標註：寄件驗證問題、話術關鍵字、可疑連結、危險附件都會編號標出。"""
    from app.visual.annotate import build_items, render_annotation

    ev = {"id": "t_annot", "input_type": "email",
          "email": {"from": "Bank <alert@secure-bank.xyz>", "from_domain": "secure-bank.xyz", "subject": "Urgent: verify your account",
                    "text": "Your account will be suspended. Log in immediately at https://secure-bank.xyz/login ➤",
                    "content_signals": {"urgency": ["immediately", "suspended", "urgent"], "credential": ["log in"], "bank": ["account"]},
                    "attachments": [{"filename": "invoice.html"}], "link_mismatches": []},
          "url_features": [{"url": "https://secure-bank.xyz/login", "host": "secure-bank.xyz",
                            "findings": [{"severity": "high", "message": "網域為近期註冊的仿冒網域，常見於釣魚"}]}],
          "rule_engine": {"indicators": [{"source": "SPF", "severity": "high", "title": "SPF 驗證失敗"}]},
          "report": {"risk_level": "高"}}
    kinds = [i["kind"] for i in build_items(ev)["items"]]
    assert kinds[:1] == ["sender"] and "keyword" in kinds and "url" in kinds and "attachment" in kinds
    assert not any("銀行" in i["text"] or "bank" in i["text"] for i in build_items(ev)["items"] if i["kind"] == "keyword")  # 主題詞不標
    r = render_annotation(ev)
    if r:                                   # 有中文字型的環境才會產生圖
        assert r["url"].endswith("annot_t_annot.png") and len(r["items"]) == len(kinds)



# ---------- 12/17 主要功能補強 ----------
def test_lookalike_domains():
    from app.analyzers.lookalike import check

    for d in ("paypa1.com", "rnicrosoft.com", "paypal-secure-login.com", "esunbnak.com", "ctbcbank.xyz", "fetc-net.top"):
        assert check(d), d
    # 官方網域、各國官方網域、和品牌無關的網域都不能誤判
    for d in ("paypal.com", "accounts.google.com", "google.com.tw", "amazon.co.jp", "paypal.me", "example.com", "applied.com"):
        assert check(d) is None, d
    assert any(f["key"] == "lookalike" for f in analyze_url("https://login.rnicrosoft.top/x")["findings"])


def test_message_mode_tw_scams():
    scams = {
        "【遠通電收】您的eTag帳戶通行費尚未繳納，今日未繳將加收罰鍰，請儘速至 https://fetc-net.top/pay 完成繳費。": "invoice_fraud",
        "因系統誤設您的訂單為分期付款，將重複扣款12期，請加LINE ID: shop_help88 由專員協助解除分期": "invoice_fraud",
        "林老師帶單，每天報一支飆股，保證獲利30%以上，快加入投資群：line.me/ti/g2/abcd": "investment_scam",
    }
    for text, attack in scams.items():
        r = asyncio.run(analyze(message=text, crawl_enabled=False, generate_image=False, save=False))
        assert r["input_type"] == "message"
        assert r["rule_engine"]["risk_level"] == "高", text
        assert r["rule_engine"]["attack_type"] == attack, text
        # 訊息沒有標頭：不能出現「沒有寄件者驗證」
        assert not any(i["source"] in ("SPF", "DKIM", "DMARC") or "寄件者驗證" in i["title"] for i in r["rule_engine"]["indicators"])
    ok = asyncio.run(analyze(message="媽，我今天晚上會晚點回家，晚餐不用等我。", crawl_enabled=False, generate_image=False, save=False))
    assert ok["rule_engine"]["risk_level"] == "低"


def test_message_parser_and_autodetect():
    from app.analyzers.email_parser import looks_like_email, parse_message

    m = parse_message("請加LINE ID: abc_123 或撥 0912-345-678，網址 post-gov-tw.top/u")
    assert m["phones"] == ["0912345678"] and m["line_ids"] == ["abc_123"]
    assert m["urls"] == ["http://post-gov-tw.top/u"]
    assert looks_like_email(raw("01_bank_login_phish.eml").decode("utf-8", "ignore"))
    assert not looks_like_email("您的包裹無法投遞，請點連結")
    c = TestClient(app)
    r = c.post("/api/analyze/email", data={"raw": "您的包裹地址不全無法投遞，請於24小時內更新 post-gov-tw.top/u",
                                           "crawl": "false", "generate_image": "false"})
    assert r.status_code == 200 and r.json()["input_type"] == "message"


def test_disguised_and_html_attachment():
    r = asyncio.run(analyze(raw_email=raw("13_html_attachment_login.eml"), crawl_enabled=False, generate_image=False, save=False))
    att = r["email"]["attachments"][0]
    assert att["disguised"] and "內含密碼欄位" in att["html_tricks"]
    titles = [i["title"] for i in r["rule_engine"]["indicators"]]
    assert "附件偽裝副檔名" in titles and "HTML 附件藏有假網頁手法" in titles
    assert r["rule_engine"]["attack_type"] == "credential_phish" and r["rule_engine"]["risk_level"] == "高"


def test_qr_code_phishing():
    from app.visual import ocr

    r = asyncio.run(analyze(raw_email=raw("12_qr_code_mfa.eml"), crawl_enabled=False, generate_image=False, save=False))
    if not ocr.available():          # 非 macOS：讀不了 QR，但流程不能壞
        assert r["email"]["qr_urls"] == []
        return
    assert r["email"]["qr_urls"] == ["https://login.rnicrosoft.top/mfa?id=8812"]
    assert "信件圖片裡藏有 QR Code 連結" in [i["title"] for i in r["rule_engine"]["indicators"]]
    assert r["rule_engine"]["risk_level"] == "高"


# ---------- 12/17 優化：快取、爬蟲安全、清理 ----------
def test_crawl_blocks_private_targets():
    from app.analyzers.dom_crawler import _blocked_target

    assert _blocked_target("http://192.168.1.1/admin")
    assert _blocked_target("http://10.0.0.5/")
    assert _blocked_target("file:///etc/passwd")
    assert _blocked_target("http://127.0.0.1:8000/demo/fake-login") is None   # 本機訓練頁例外


def test_llm_cache_roundtrip(tmp_path, monkeypatch):
    from app.config import settings
    from app.reasoning import llm_cache

    monkeypatch.setattr(llm_cache, "_DIR", tmp_path)
    monkeypatch.setattr(settings, "llm_cache", True)
    assert llm_cache.get("report", "sys", "user") is None
    llm_cache.put("report", "sys", "user", {"raw": {"a": 1}, "name": "m", "trace": {}})
    assert llm_cache.get("report", "sys", "user")["raw"] == {"a": 1}
    assert llm_cache.get("report", "sys", "other user") is None     # prompt 不同就不能命中


def test_cleanup_and_clear_history(tmp_path, monkeypatch):
    import json as _json
    import time as _time

    from app import pipeline
    from app.config import settings

    gen, data = tmp_path / "generated", tmp_path / "data"
    for d in (gen, data / "results", data / "eval", data / "cache"):
        d.mkdir(parents=True)
    monkeypatch.setattr(settings, "generated_dir", gen)
    monkeypatch.setattr(settings, "data_dir", data)
    monkeypatch.setattr(settings, "history_file", data / "history.jsonl")
    for n in ("used.png", "eval.png", "orphan_old.png", "orphan_new.png"):
        (gen / n).write_bytes(b"x")
    old = _time.time() - 3 * 86400
    for n in ("used.png", "eval.png", "orphan_old.png"):
        os.utime(gen / n, (old, old))
    (data / "results" / "abc.json").write_text(_json.dumps({"card": "/static/generated/used.png"}))
    (data / "eval" / "e.json").write_text(_json.dumps({"img": "generated/eval.png"}))
    (data / "history.jsonl").write_text("{}\n")
    (data / "cache" / "report_x.json").write_text("{}")
    assert pipeline.cleanup_generated() == 1                  # 只刪「舊的、沒被用到」的
    assert sorted(p.name for p in gen.iterdir()) == ["eval.png", "orphan_new.png", "used.png"]
    out = pipeline.clear_history()
    assert out == {"results": 1, "images": 1, "cache": 1}
    assert (gen / "eval.png").exists() and not (gen / "used.png").exists() and not (data / "history.jsonl").exists()
