"""拆解評分：
1) prompt 本身（只給信件＋prompt 文字，不看圖）：如果完美照畫，看得出是這封信嗎？
2) 模型照畫程度（只給 prompt＋圖，不給信件）：prompt 裡的物件有沒有畫出來、文字有沒有亂碼。
3) 盲測（信件＋A/B 兩張同 seed 的圖，隨機順序）：哪張更像這封信、清楚度。"""
import base64, email, json, random, re, sys, time
from email import policy
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))
import httpx
from app.config import settings as s

OUT = str(__import__("pathlib").Path(__file__).resolve().parent.parent / "data" / "relax")   # 實驗輸出（不上傳）
ROOT = str(__import__("pathlib").Path(__file__).resolve().parent.parent)
rows = json.load(open(f"{OUT}/gen.json"))
random.seed(7)


def b64(p):
    return {"type": "image_url", "image_url": {"url": "data:image/png;base64," + base64.b64encode(open(p, "rb").read()).decode()}}


def ask(content):
    for attempt in range(6):
        model = ["gemini-3.5-flash", "gemini-3.5-flash-lite"][attempt % 2]
        try:
            r = httpx.post(f"{s.llm_base_url}/chat/completions", headers={"Authorization": f"Bearer {s.llm_api_key}"}, timeout=90,
                           json={"model": model, "temperature": 0, "messages": [{"role": "user", "content": content}],
                                 "response_format": {"type": "json_object"}})
            if r.status_code == 200:
                return json.loads(r.json()["choices"][0]["message"]["content"])
        except Exception:
            pass
        time.sleep(4 + 2 * attempt)
    return {}


def email_text(path):
    m = email.message_from_bytes(open(f"{ROOT}/{path}", "rb").read(), policy=policy.default)
    try:
        b = m.get_body(("plain", "html")); body = b.get_content() if b else ""
    except Exception:
        body = ""
    body = " ".join(re.sub(r"<[^>]+>", " ", body).split())[:1500]
    return f"主旨：{m['subject']}\n寄件人：{m['from']}\n內文節錄：{body}"


res = []
for o in rows:
    et = email_text(o["path"])
    out = {"file": o["file"], "brand": o["B"]["brand"]}
    # 1) prompt 文字
    order = random.sample(["A", "B"], 2)
    q = (f"以下是一封郵件，以及兩段要交給 AI 畫圖的英文畫面描述（prompt）。\n{et}\n\n"
         f"描述1：{o[order[0]]['prompt']}\n\n描述2：{o[order[1]]['prompt']}\n\n"
         "假設 AI 能完美照描述畫出來，請分別評分（1–5）：specific＝看過這封信的人看到圖，能認出是這封信（冒充誰、用什麼手法）。"
         '只輸出 JSON：{"p1_specific":n,"p2_specific":n,"reason":"中文一句"}')
    d = ask([{"type": "text", "text": q}])
    out["prompt_specific"] = {order[0]: d.get("p1_specific"), order[1]: d.get("p2_specific")}
    out["prompt_reason"] = d.get("reason")
    # 2) 照畫程度 & 3) 盲測
    out["adherence"], out["garbled"], out["missing"], out["pairs"] = {"A": [], "B": []}, {"A": [], "B": []}, {"A": [], "B": []}, []
    for i in range(2):
        for v in ("A", "B"):
            q = (f"這是畫圖用的英文描述：\n{o[v]['prompt']}\n\n請看圖評分：adherence（1–5）＝描述裡的主要物件、關係與構圖有沒有畫出來；"
                 "missing＝沒畫出來或畫錯的物件（中文，沒有就空陣列）；garbled＝圖上有沒有拼錯或看不懂的文字（true/false，沒有文字就 false）。"
                 '只輸出 JSON：{"adherence":n,"missing":["..."],"garbled":true/false}')
            d = ask([{"type": "text", "text": q}, b64(o[v]["images"][i])])
            out["adherence"][v].append(d.get("adherence")); out["missing"][v].append(d.get("missing")); out["garbled"][v].append(d.get("garbled"))
            time.sleep(1)
        order = random.sample(["A", "B"], 2)
        q = (f"以下是一封釣魚／詐騙或正常郵件，以及兩張為它畫的警示插圖（圖1、圖2）。\n{et}\n\n請評分（1–5）："
             "specific＝看過這封信的人能從圖認出是這封信（冒充誰、用什麼手法）；clarity＝物件清楚、不變形、畫面一眼看懂；"
             "better＝整體哪張更適合當這封信的警示插圖（1 或 2）。"
             '只輸出 JSON：{"img1_specific":n,"img1_clarity":n,"img2_specific":n,"img2_clarity":n,"better":1或2,"reason":"中文一句"}')
        d = ask([{"type": "text", "text": q}, b64(o[order[0]]["images"][i]), b64(o[order[1]]["images"][i])])
        pr = {"seed_idx": i, "better": order[int(d.get("better", 1)) - 1] if d.get("better") in (1, 2, "1", "2") else None,
              "reason": d.get("reason")}
        for k, v in enumerate(order, 1):
            pr[f"{v}_specific"] = d.get(f"img{k}_specific"); pr[f"{v}_clarity"] = d.get(f"img{k}_clarity")
        out["pairs"].append(pr)
        time.sleep(1)
    res.append(out)
    print(json.dumps(out, ensure_ascii=False), flush=True)
    json.dump(res, open(f"{OUT}/judge.json", "w"), ensure_ascii=False, indent=1)


def avg(xs):
    xs = [x for x in xs if isinstance(x, (int, float))]
    return round(sum(xs) / len(xs), 2) if xs else None


for v in ("A", "B"):
    print(v, "prompt具體", avg([r["prompt_specific"][v] for r in res]),
          "照畫", avg([a for r in res for a in r["adherence"][v]]),
          "圖具體", avg([p[f"{v}_specific"] for r in res for p in r["pairs"]]),
          "清楚", avg([p[f"{v}_clarity"] for r in res for p in r["pairs"]]),
          "亂碼", sum(bool(g) for r in res for g in r["garbled"][v]),
          "勝", sum(p["better"] == v for r in res for p in r["pairs"]))
