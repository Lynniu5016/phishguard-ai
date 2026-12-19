const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let activeTab = "eml";
let selectedFile = null;
let selectedSample = null;

// ---------- 狀態列 ----------
async function loadStatus() {
  try {
    const s = await (await fetch("/api/status")).json();
    const llm = { anthropic: `LLM：Claude (${s.llm_model})`, openai_compatible: `LLM：${s.llm_endpoint || "OpenAI 相容"} (${s.llm_model})`, rule: "LLM：未設定（規則引擎）" }[s.llm_provider] || s.llm_provider;
    const pills = [
      [llm, s.llm_provider !== "rule"],
      ["VirusTotal", s.virustotal],
      ["RDAP/WHOIS", s.rdap],
      ["Playwright 動態爬蟲", s.live_crawl],
      ["DNS 即時驗證", s.dns_auth_check],
      [{ flux: `圖像：${({ schnell: "FLUX.1-schnell", flux3: "FLUX 3 Image Klein", zimage: "Z-Image Turbo", krea2: "Krea 2 Turbo" })[s.flux_variant] || "FLUX.2 klein 4B"}`, sdxl: `圖像：Stable Diffusion (${s.sd_model})` }[s.image_engine] || "圖卡：SVG 模式", s.image_engine !== "svg"],
    ];
    // 隱私提醒寫出實際使用的服務
    const prov = s.llm_provider === "rule" ? null : (s.llm_endpoint || (s.llm_provider === "anthropic" ? "Anthropic Claude" : "雲端 LLM"));
    if (!prov) $("#privacyNote").textContent = "目前未設定雲端語言模型，報告由本機規則引擎產生，郵件或訊息內容不會送出。";
    else if (prov === "本地模型") $("#privacyNote").textContent = "目前使用本地語言模型，郵件或訊息內容不會離開這台電腦。";
    else $("#privacyNote").innerHTML = `隱私提醒：分析時，郵件或訊息內容會送到 <b>${esc(prov)}</b> 產生白話報告`
      + (prov === "Google Gemini" ? "；Gemini 免費方案的內容可能被 Google 用來改進產品" : "")
      + "。請避免上傳含有個資、密碼或公司機密的內容；分析紀錄可隨時按「清除紀錄」刪除。圖卡在這台電腦上生成，不會上傳。";
    $("#status").innerHTML = pills.map(([t, on]) => `<span class="pill ${on ? "on" : "off"}">${esc(t)}</span>`).join("");
  } catch (e) { /* ignore */ }
}

// ---------- 分頁 ----------
$$(".tab").forEach((b) => b.addEventListener("click", () => {
  activeTab = b.dataset.tab;
  $$(".tab").forEach((x) => x.classList.toggle("active", x === b));
  $$(".tab-body").forEach((x) => x.classList.toggle("hidden", x.dataset.body !== activeTab));
  if (activeTab === "sample") loadSamples();
}));

// ---------- 檔案拖放 ----------
const drop = $("#drop");
$("#emlFile").addEventListener("change", (e) => setFile(e.target.files[0]));
["dragover", "dragenter"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => setFile(e.dataTransfer.files[0]));
function setFile(f) { if (!f) return; selectedFile = f; $("#dropText").textContent = `已選擇：${f.name}（${(f.size / 1024).toFixed(1)} KB）`; }

// ---------- 簡訊／LINE 範例（虛構網域與號碼） ----------
const MSG_EX = {
  etag: "【遠通電收】您的eTag帳戶通行費尚未繳納，今日未繳將加收罰鍰，請儘速至 https://fetc-net.top/pay 完成繳費。",
  atm: "您好，這裡是購物網客服，因系統誤設您的訂單為分期付款，將重複扣款12期，請加LINE ID: shop_help88 由專員協助解除分期，或撥 0912-345-678。",
  invest: "林老師帶單，每天報一支飆股，保證獲利30%以上，名額有限，快加入投資群：line.me/ti/g2/abcd",
  post: "中華郵政：您的包裹因地址不全無法投遞，請於24小時內更新地址 post-gov-tw.top/u 否則將退回。",
  ok: "媽，我今天晚上會晚點回家，晚餐不用等我，冰箱有水果記得吃。",
};
document.querySelectorAll("#msgExamples .chip").forEach((b) => b.addEventListener("click", () => { $("#msgText").value = MSG_EX[b.dataset.ex]; $("#msgSender").value = ""; }));

$("#demoUrl").addEventListener("click", (e) => { e.preventDefault(); $("#urlInput").value = `${location.origin}/demo/fake-login`; });

// ---------- 樣本 ----------
async function loadSamples() {
  const { samples } = await (await fetch("/api/samples")).json();
  if (!samples.length) { $("#sampleList").innerHTML = "尚無樣本。執行 <code>python scripts/fetch_phishing_pot.py</code> 下載 Phishing-Pot 真實樣本。"; return; }
  $("#sampleList").innerHTML = samples.map((s, i) => `<div class="sample" data-i="${i}"><span>${esc(s.name)}</span><span class="g">${esc(s.group)}</span></div>`).join("");
  $$(".sample").forEach((el) => el.addEventListener("click", () => {
    $$(".sample").forEach((x) => x.classList.remove("sel")); el.classList.add("sel");
    selectedSample = samples[+el.dataset.i];
  }));
}

// ---------- 流程動畫 ----------
let flowTimer;
function runFlow() {
  const steps = $$(".flow li");
  steps.forEach((s) => s.classList.remove("active", "done"));
  const msgs = ["接收輸入…", "解析 SPF/DKIM/DMARC、Playwright 擷取 DOM、查詢 VirusTotal / RDAP…", "LLM 推理中，產生白話風險報告…", "萃取視覺要素並生成警示圖卡…"];
  let i = 0;
  const tick = () => {
    steps.forEach((s, j) => { s.classList.toggle("done", j < i); s.classList.toggle("active", j === i); });
    $("#progressText").textContent = msgs[Math.min(i, 3)];
    if (i < 3) i++;
  };
  tick();
  flowTimer = setInterval(tick, 3500);
}
function finishFlow() { clearInterval(flowTimer); $$(".flow li").forEach((s) => { s.classList.remove("active"); s.classList.add("done"); }); }

// ---------- 分析 ----------
$("#analyzeBtn").addEventListener("click", async () => {
  const crawl = $("#optCrawl").checked, img = $("#optImage").checked;
  let req;
  if (activeTab === "eml" || activeTab === "raw") {
    const fd = new FormData();
    if (activeTab === "eml") { if (!selectedFile) return alert("請先選擇 .eml 檔"); fd.append("file", selectedFile); }
    else { const raw = $("#rawEmail").value.trim(); if (!raw) return alert("請貼上郵件原始碼"); fd.append("raw", raw); }
    fd.append("crawl", crawl); fd.append("generate_image", img); fd.append("defer_image", true);
    req = fetch("/api/analyze/email", { method: "POST", body: fd });
  } else if (activeTab === "msg") {
    const text = $("#msgText").value.trim(); if (!text) return alert("請貼上訊息內容");
    const fd = new FormData(); fd.append("text", text); fd.append("sender", $("#msgSender").value.trim());
    fd.append("crawl", crawl); fd.append("generate_image", img); fd.append("defer_image", true);
    req = fetch("/api/analyze/message", { method: "POST", body: fd });
  } else if (activeTab === "url") {
    const url = $("#urlInput").value.trim(); if (!url) return alert("請輸入網址");
    req = fetch("/api/analyze/url", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url, crawl, generate_image: img, defer_image: true }) });
  } else {
    if (!selectedSample) return alert("請選擇一個樣本");
    const fd = new FormData(); fd.append("name", selectedSample.name); fd.append("group", selectedSample.group);
    fd.append("crawl", crawl); fd.append("generate_image", img); fd.append("defer_image", true);
    req = fetch("/api/analyze/sample", { method: "POST", body: fd });
  }
  $("#analyzeBtn").disabled = true; $("#progress").classList.remove("hidden"); $("#result").classList.add("hidden");
  runFlow();
  try {
    const r = await req;
    const data = await r.json();
    if (!r.ok) throw new Error(data.detail || r.statusText);
    render(data);
    loadHistory();
    if (data.visual && data.visual.pending) waitForCard(data.id);   // 報告先出來，圖卡畫好再補上
  } catch (e) {
    $("#result").classList.remove("hidden");
    $("#verdict").className = "verdict mid";
    $("#verdict").innerHTML = `<div class="icon">⚠️</div><div><h2>分析失敗</h2><p>${esc(e.message)}</p></div>`;
  } finally {
    clearInterval(flowTimer);
    if (!cardPoll || !$("#cardStatus")) finishFlow();
    $("#analyzeBtn").disabled = false; $("#progress").classList.add("hidden");
  }
});

// ---------- 呈現 ----------
const LVL = { "高": ["high", "🚨"], "中": ["mid", "⚠️"], "低": ["low", "✅"] };
function kv(obj) { return `<dl class="kv">${Object.entries(obj).filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => `<dt>${esc(k)}</dt><dd>${typeof v === "object" ? esc(JSON.stringify(v)) : esc(v)}</dd>`).join("")}</dl>`; }

// 圖卡在背景生成：每 1.5 秒查一次結果，畫好就補上（最多等 3 分鐘）
let cardPoll = null;
function waitForCard(id) {
  clearInterval(cardPoll);
  const t0 = Date.now();
  const steps = $$(".flow li");
  steps.forEach((s, j) => { s.classList.toggle("done", j < 2); s.classList.toggle("active", j === 2); });
  cardPoll = setInterval(async () => {
    const secs = Math.round((Date.now() - t0) / 1000);
    const st = $("#cardStatus"); if (st) st.textContent = `正在為這封信設計並繪製警示圖卡…（${secs} 秒）`;
    if (Date.now() - t0 > 180000) { clearInterval(cardPoll); if (st) st.textContent = "圖卡生成逾時，請稍後從分析紀錄重新開啟"; return; }
    try {
      const r = await fetch(`/api/result/${id}`); if (!r.ok) return;
      const d = await r.json();
      if (d.visual && !d.visual.pending) { clearInterval(cardPoll); render(d, { scroll: false }); finishFlow(); }
    } catch (e) { /* 下次再試 */ }
  }, 1500);
}

function render(d, opts = {}) {
  if (!(d.visual && d.visual.pending)) clearInterval(cardPoll);
  const rep = d.report, [cls, icon] = LVL[rep.risk_level] || LVL["中"];
  $("#result").classList.remove("hidden");
  $("#verdict").className = `verdict ${cls}`;
  $("#verdict").innerHTML = `<div class="icon">${icon}</div>
    <div class="v-main"><p class="v-eyebrow">${esc(rep.risk_level)}風險・${esc(rep.verdict)}</p><h2>${esc(rep.headline)}</h2><p>手法：${esc(d.rule_engine.attack_label)}</p></div>
    <div class="gauge"><div class="num">${rep.risk_score}</div><small>風險分數 / 100</small><div class="bar"><i style="width:${rep.risk_score}%"></i></div></div>`;
  $("#summary").textContent = rep.summary;
  $("#technique").textContent = rep.attack_technique;
  $("#findings").innerHTML = (rep.key_findings || []).map((f) => `<li><span class="sev ${esc(f.severity)}">${{ high: "高", medium: "中", low: "低" }[f.severity] || "?"}</span><div><b>${esc(f.title)}</b>${esc(f.explanation)}</div></li>`).join("") || "<li>未發現明顯可疑跡象</li>";
  $("#recs").innerHTML = (rep.recommendations || []).map((r) => `<li>${esc(r)}</li>`).join("");
  $("#tip").textContent = rep.education_tip;
  const tm = d.timings || {};
  const parts = [["解析", tm.parse], ["情資/爬蟲", tm.intel_and_crawl], ["LLM", tm.llm]].filter(([, v]) => v !== undefined).map(([k, v]) => `${k} ${v}s`);
  parts.push(`圖像 ${tm.image !== undefined ? tm.image + "s" : "生成中"}`);
  $("#llmMeta").textContent = `報告生成：${rep.llm_provider}${rep.llm_error ? "（錯誤：" + rep.llm_error + "）" : ""}｜耗時 ${tm.total ?? tm.total_text}s（${parts.join("・")}）`;

  lastResult = d;
  $("#helpBox").classList.toggle("hidden", rep.risk_level === "低");
  $("#copyDone").textContent = "";

  // Auth（簡訊／LINE 訊息沒有寄件者驗證）
  if (d.auth && Object.keys(d.auth).length) {
    $("#authBadges").innerHTML = ["spf", "dkim", "dmarc"].map((p) => {
      const a = d.auth[p] || {}; const c = a.result === "pass" ? "pass" : (a.result === "none" || a.result === "unknown") ? "none" : "fail";
      const sym = c === "pass" ? "✅" : c === "none" ? "➖" : "❌";
      return `<div class="auth ${c}" title="${esc(a.detail)}">${p.toUpperCase()}<b>${sym} ${esc(a.label)}</b><small>${esc(a.source)}</small></div>`;
    }).join("");
    $("#authBadges").classList.remove("hidden");
  } else $("#authBadges").classList.add("hidden");

  const inds = d.rule_engine.indicators || [];
  $("#indCount").textContent = `${inds.length} 項，規則分數 ${d.rule_engine.score}`;
  $("#indTable").innerHTML = inds.map((i) => `<tr><td><span class="sev ${i.severity}" style="color:#fff;border-radius:6px;padding:0 6px">${i.severity}</span></td><td>${esc(i.source)}</td><td><b>${esc(i.title)}</b><br><small>${esc(i.detail)}</small></td></tr>`).join("");

  const e = d.email;
  const attTxt = (a) => a.filename + (a.disguised ? "（偽裝副檔名）" : "") + ((a.html_tricks || []).length ? `（${a.html_tricks.join("、")}）` : "");
  $("#emailInfo").innerHTML = e ? kv({ 輸入類型: e.is_message ? "簡訊／LINE 訊息" : "電子郵件", 主旨: e.subject, [e.is_message ? "來源" : "寄件人"]: e.from,
    "Reply-To": e.reply_to, "Return-Path": e.return_path, 日期: e.date,
    連結: (e.urls || []).slice(0, 8).join("\n"), "圖片中的 QR Code": (e.qr_urls || []).join("\n"),
    電話: (e.phones || []).join("、"), "LINE ID": (e.line_ids || []).join("、"), 附件: (e.attachments || []).map(attTxt).join(", "),
    "社交工程關鍵字": Object.entries(e.content_signals || {}).map(([k, v]) => `${k}: ${v.join("、")}`).join("｜"),
    "寄送路徑 (Received)": (e.received_hops || []).map((h) => `${h.from || "?"} [${h.ip || "-"}] → ${h.by || "?"}`).join("\n") }) : "<p>（網址分析，無郵件）</p>";

  const dom = d.dom;
  $("#domInfo").innerHTML = dom ? kv({ 引擎: dom.engine, 可連線: dom.reachable, 狀態碼: dom.status, 最終網址: dom.final_url, 頁面標題: dom.title,
    密碼欄位: dom.password_fields, 表單: (dom.forms || []).map((f) => `${f.method.toUpperCase()} → ${f.action}${f.has_password ? "（含密碼）" : ""}`).join("\n"),
    外部連結比例: dom.external_link_ratio, 重新導向: (dom.redirect_chain || []).join("\n"), 頁面文字: dom.text_excerpt, 備註: dom.note }) : "<p>未執行動態爬蟲</p>";

  const vt = (d.intel || {}).virustotal || {}, rd = (d.intel || {}).rdap || {};
  const vtTxt = (s) => s ? (s.total !== undefined ? `惡意 ${s.malicious}／可疑 ${s.suspicious}／無害 ${s.harmless}／共 ${s.total} 引擎` : (s.note || s.error)) : "";
  $("#intelInfo").innerHTML = kv({ 分析目標: d.target_url, "VirusTotal 網址": vt.enabled === false ? vt.note : vtTxt(vt.url),
    "VirusTotal 網域": vtTxt(vt.domain), "VT 標記引擎": ((vt.url || {}).flagged_by || []).join("、"), VT連結: vt.permalink,
    註冊日期: rd.created, 網域年齡: rd.age_days !== undefined ? `${rd.age_days} 天` : "", 註冊商: rd.registrar, 資料來源: rd.source, 備註: rd.note || rd.error });
  $("#rawJson").textContent = JSON.stringify(d, null, 2);

  // 可疑處標註（程式直接畫，和報告一起回傳）
  const an = d.annotation;
  if (an && an.url) {
    $("#annotBox").innerHTML = `<a href="${an.url}" target="_blank"><img src="${an.url}" alt="信件可疑處標註"></a>`;
    $("#annotDownload").href = an.url; $("#annotPanel").classList.remove("hidden");
  } else $("#annotPanel").classList.add("hidden");

  // 圖卡
  const v = d.visual || {};
  const url = v.card_url || v.image_url;
  if (v.pending) {
    $("#cardBox").innerHTML = `<div class="card-wait"><div class="spinner"></div><p id="cardStatus">正在為這封信設計並繪製警示圖卡…</p></div>`;
    $("#cardDownload").classList.add("hidden");
  } else if (url) {
    $("#cardBox").innerHTML = url.endsWith(".svg") ? `<img src="${url}" alt="警示圖卡">` : `<img src="${url}" alt="警示圖卡">`;
    $("#cardDownload").href = url; $("#cardDownload").classList.remove("hidden");
  } else { $("#cardBox").innerHTML = `<p class="meta">${esc(v.generator || "未生成圖卡")}</p>`; $("#cardDownload").classList.add("hidden"); }
  $("#imgPrompt").textContent = v.prompt || ""; $("#imgNeg").textContent = v.negative_prompt || "";
  $("#imgGen").textContent = `生成器：${v.generator || "-"}${v.image_error ? "｜" + v.image_error : ""}`;

  renderTrace(d);

  if (dom && dom.screenshot) { $("#shot").src = dom.screenshot; $("#shotPanel").classList.remove("hidden"); }
  else $("#shotPanel").classList.add("hidden");
  if (opts.scroll !== false) $("#result").scrollIntoView({ behavior: "smooth" });
}

// ---------- 分享與列印 ----------
let lastResult = null;
function familyText(d) {
  const r = d.report, what = (d.email && d.email.is_message) ? "這則訊息" : d.email ? "這封信" : "這個網址";
  const lines = [`【防詐提醒】${what}被判定為「${r.risk_level}風險」（${r.risk_score}/100）`, r.headline, ""];
  const f = (r.key_findings || []).slice(0, 3);
  if (f.length) { lines.push("可疑的地方："); f.forEach((x) => lines.push(`・${x.title}`)); lines.push(""); }
  const rec = (r.recommendations || []).slice(0, 3);
  if (rec.length) { lines.push("建議："); rec.forEach((x, i) => lines.push(`${i + 1}. ${x}`)); lines.push(""); }
  if (r.risk_level !== "低") lines.push("有疑問先撥 165 反詐騙專線，不要點連結、不要回電訊息裡的號碼。");
  lines.push("（由 PhishGuard AI 分析）");
  return lines.join("\n");
}
$("#copyFamily").addEventListener("click", async () => {
  if (!lastResult) return;
  const t = familyText(lastResult);
  try { await navigator.clipboard.writeText(t); $("#copyDone").textContent = "已複製，可以貼到 LINE 傳給家人"; }
  catch (e) { window.prompt("複製下面的文字：", t); }
});
$("#printReport").addEventListener("click", () => window.print());

// ---------- AI 生成紀錄 ----------
function kvTable(obj) {
  return Object.entries(obj).filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(typeof v === "object" ? JSON.stringify(v) : v)}</td></tr>`).join("");
}

function renderTrace(d) {
  const t = d.llm_trace || {};
  const u = t.usage || {};
  const tokens = u.prompt_tokens !== undefined ? `輸入 ${u.prompt_tokens}／輸出 ${u.completion_tokens}／合計 ${u.total_tokens}`
    : u.input_tokens !== undefined ? `輸入 ${u.input_tokens}／輸出 ${u.output_tokens}` : "";
  $("#llmTraceTable").innerHTML = kvTable({
    "供應商／模型": t.provider, "回應模型": t.model, "API 端點": t.endpoint, "回應 ID": t.response_id,
    "Token 用量": tokens, "生成參數": t.params, "耗時": t.latency_s !== undefined ? `${t.latency_s} 秒` : "",
    "生成時間": t.generated_at ? new Date(t.generated_at).toLocaleString() : "", "錯誤": t.error, "備註": t.note,
  });
  $("#llmSys").textContent = t.system_prompt || "（無）";
  $("#llmUser").textContent = t.user_prompt || "（無）";
  let raw = t.raw_output || "（無）";
  try { raw = JSON.stringify(JSON.parse(raw), null, 2); } catch (e) { /* 保留原文 */ }
  $("#llmRaw").textContent = raw;

  const v = d.visual || {}, it = v.image_trace || {};
  $("#imgTraceTable").innerHTML = kvTable({
    "生成器": v.generator, "Pipeline": it.pipeline, "裝置／精度": it.device ? `${it.device} / ${it.dtype}` : "",
    "VAE": it.vae, "Seed（可重現）": it.seed, "步數": it.num_inference_steps, "Guidance": it.guidance_scale,
    "尺寸": it.width ? `${it.width}×${it.height}` : "",
    "耗時": it.latency_s !== undefined ? `生成 ${it.latency_s} 秒（${it.candidates_n || 1} 張）＋挑圖 ${it.rank_latency_s ?? 0} 秒` : "",
    "自動挑圖": it.ranker,
    "畫面來源": { visual_brief: "圖像企劃（第二次 LLM 呼叫，依信件細節設計）", llm_scene: "LLM 依這封信寫的畫面描述", llm: "LLM 依信件內容選擇的誘餌", preset: "攻擊類型預設誘餌" }[v.subject_source] || v.subject_source,
    "企劃耗時": d.brief_trace && d.brief_trace.latency_s !== undefined ? `${d.brief_trace.latency_s} 秒（${esc(d.brief_trace.provider || "")}）` : "",
    "企劃錯誤": d.brief_trace && d.brief_trace.error,
    "備援誘餌": v.bait ? `${v.bait_zh}（${v.bait}）` : "",
    "每張耗時": it.per_image_s ? it.per_image_s.map((x) => `${x} 秒`).join("、") : "",
    "Prompt": v.prompt, "錯誤": v.image_error,
  });
  const thumbs = [];
  if (v.image_url) thumbs.push(`<figure><a href="${v.image_url}" target="_blank"><img src="${v.image_url}" alt="SD 原圖"></a><figcaption>① SD 原圖（${esc(it.width || "")}px）</figcaption></figure>`);
  if (v.card_url) thumbs.push(`<figure><a href="${v.card_url}" target="_blank"><img src="${v.card_url}" alt="最終圖卡"></a><figcaption>② 合成後的警示圖卡</figcaption></figure>`);
  $("#imgThumbs").innerHTML = thumbs.join("");
  // 圖像企劃：信件細節 → 道具 → 構圖
  const ACT = { login: "要你登入／輸入密碼", open_attachment: "要你開附件", transfer_money: "要你匯款", pay_fee: "要你付小額費用",
    give_card: "要你填卡號", give_personal_info: "要你填個資", call_phone: "要你打電話", reply_email: "要你回信給資料",
    connect_wallet: "要你連接錢包", click_link: "要你點連結", none: "沒有要求" };
  const b = v.brief;
  const NAMES = { lure: "主角（誘餌）", disguise: "冒充對象", pressure: "施壓道具", target: "想偷的東西" };
  const COMP = { hooked_lure: "主角掛在魚鉤上", hook_grabs_target: "魚鉤從主角裡勾走想偷的東西", safe_display: "主角＋小綠勾（正常信）" };
  const TYPE = { screen: "假網站／假 App：手機螢幕只放品牌名和一個大圖示", object: "實體物品＋品牌名" };
  if (b && b.mode === "v9") {
    $("#imgBrief").innerHTML = `<h4>圖像企劃</h4>
      <p class="meta">故事：${esc(b.story_zh || "")}</p>
      <p class="meta">信件細節：${(b.email_details || []).map(esc).join("／")}</p>
      <table class="kv-table"><tr><th>品牌字</th><td>${esc(b.brand || "（無）")}</td></tr>
      <tr><th>畫法</th><td>${esc(TYPE[b.scene_type] || b.scene_type || "")}</td></tr>
      <tr><th>騙術動作</th><td>${esc(ACT[b.action] || b.action || "（無）")}</td></tr>
      <tr><th>畫面</th><td>${esc(b.scene || "")}${(b.notes || []).length ? `<br><small>程式調整：${(b.notes || []).map(esc).join("、")}</small>` : ""}</td></tr></table>`;
  } else
  $("#imgBrief").innerHTML = b ? `<h4>圖像企劃</h4>
    <p class="meta">故事：${esc(b.story_zh || "")}</p>
    <p class="meta">信件細節：${(b.email_details || []).map(esc).join("／")}</p>
    <table class="kv-table"><tr><th>構圖</th><td>${esc(COMP[b.composition] || b.composition)}</td></tr>
    <tr><th>騙術動作</th><td>${esc(ACT[b.action] || b.action || "（無）")}</td></tr>` +
    Object.keys(NAMES).map((k) => {
      const raw = (b.raw || {})[k], used = (b.props || {})[k], note = (b.notes || {})[k];
      if (!raw && !used) return "";
      return `<tr><th>${NAMES[k]}</th><td>${used ? esc(used) : "<s>（不畫）</s>"}${note ? `<br><small>${esc(note)}</small>` : ""}</td></tr>`;
    }).join("") + "</table>" : "";
  const cands = it.candidates || [];
  $("#imgCands").innerHTML = cands.length > 1
    ? `<p class="meta">候選圖：CLIP 逐項比對每個元素，▲＝這張的該元素比其他候選更明顯；加權總分最高、文字最少的採用（綠框）</p><div class="cands">` +
      cands.map((c) => `<figure class="${c.chosen ? "chosen" : ""}"><img src="${c.url}" alt="候選"><figcaption>${c.score ?? ""}${c.chosen ? " ✓ 採用" : ""}` +
        (c.elements ? "<br>" + c.elements.map((e, j) => {
          const best = Math.max(...cands.map((o) => (o.elements && o.elements[j] ? o.elements[j].margin : -9)));
          return `${esc(e.name)}${e.margin >= best ? "▲" : ""}`;
        }).join(" ") : "") + `</figcaption></figure>`).join("") + "</div>"
    : "";
}

// ---------- 歷史 ----------
async function loadHistory() {
  const { items } = await (await fetch("/api/history")).json();
  $("#history").innerHTML = items.length ? items.map((h) => `<div class="hist" data-id="${esc(h.id)}"><span class="lvl ${esc(h.risk_level)}">${esc(h.risk_level)} ${h.risk_score}</span><span class="t">${esc(h.title)}</span><small>${esc(h.attack_label)}・${new Date(h.created_at).toLocaleString()}</small></div>`).join("") : "<p class='meta'>尚無紀錄</p>";
  $$(".hist").forEach((el) => el.addEventListener("click", async () => {
    const r = await fetch(`/api/result/${el.dataset.id}`); if (r.ok) { const d = await r.json(); render(d); if (d.visual && d.visual.pending) waitForCard(d.id); }
  }));
}

$("#clearHistory").addEventListener("click", async () => {
  if (!confirm("確定要清除所有分析紀錄嗎？分析過的訊息、報告和圖卡都會刪除，無法復原。")) return;
  const r = await fetch("/api/history", { method: "DELETE" });
  const d = await r.json();
  if (!r.ok) return alert(d.detail || "清除失敗");
  loadHistory();
});

loadStatus(); loadHistory();
