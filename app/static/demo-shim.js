// GitHub Pages 展示版專用：沒有 Python 伺服器，把 /api/* 請求改成讀取預先分析好的 JSON。
// 只在 scripts/build_static_demo.py 產生的靜態網站裡載入；本機與 Colab 版不會用到。
(function () {
  const realFetch = window.fetch.bind(window);
  const NO = "這是 GitHub Pages 展示版，只能查看預先分析好的範例（樣本庫的示範信、簡訊範例按鈕）。"
    + "要分析自己的郵件、訊息或網址，請用 README 裡的 Colab 版，或在自己電腦執行。";
  const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { "Content-Type": "application/json" } });
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  let indexP = null;
  const index = () => indexP || (indexP = realFetch("demo/index.json").then((r) => r.json()));
  const norm = (s) => String(s || "").replace(/\s+/g, " ").trim();
  const result = async (id) => { await wait(1400); return realFetch(`demo/results/${id}.json`); };   // 留一點時間讓流程動畫跑

  window.fetch = async (url, opt = {}) => {
    if (typeof url !== "string" || !url.startsWith("/api/")) return realFetch(url, opt);
    const path = url.split("?")[0], method = (opt.method || "GET").toUpperCase();
    const I = await index();
    const body = opt.body instanceof FormData ? opt.body : null;
    if (path === "/api/status") return json(I.status);
    if (path === "/api/samples") return json({ samples: I.samples });
    if (path === "/api/evaluation") return realFetch("demo/evaluation.json");
    if (path === "/api/history") return method === "DELETE" ? json({ detail: "展示版的紀錄是固定範例，不能清除" }, 409) : json({ items: I.history });
    if (path.startsWith("/api/result/")) return realFetch(`demo/results/${path.slice(12)}.json`);
    if (path === "/api/analyze/sample" && body) {
      const id = I.bySample[body.get("name")];
      return id ? result(id) : json({ detail: NO }, 404);
    }
    if ((path === "/api/analyze/message" || path === "/api/analyze/email") && body) {
      const id = I.byMessage[norm(body.get("text") || body.get("raw"))];
      if (id) return result(id);
    }
    return json({ detail: NO }, 400);
  };

  window.addEventListener("load", () => setTimeout(() => {
    const p = document.querySelector("#privacyNote");
    if (p) p.textContent = "展示版：所有結果都是事先在作者電腦上分析好的，你在這裡輸入的內容不會送到任何地方。";
  }, 600));
})();
