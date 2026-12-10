/* 预写重放台 · 撕裂页探测 */
(function () {
  const api = "/api/torns";
  const title = "撕裂页探测";
  async function refresh() {
    const rows = await WR.get(api);
    WR.renderTable(document.getElementById("data-table"), rows.items || [], ['id', 'status', 'torn_no', 'brief']);
    const sum = await WR.get(api + "/summary");
    document.getElementById("summary-box").textContent = JSON.stringify(sum, null, 2);
  }
  function bind() {
    WR.wireChrome();
    document.getElementById("btn-refresh").onclick = () => refresh().catch((e) => WR.flash(e, true));
    document.getElementById("action-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const fd = new FormData(e.target);
        const body = {};
        fd.forEach((v, k) => { body[k] = v; });
        await WR.post(api, body);
        WR.flash(title + "已写入", false);
        e.target.reset();
        await refresh();
      } catch (ex) { WR.flash(ex, true); }
    };
    document.getElementById("btn-cross").onclick = async () => {
      try {
        const ref = document.getElementById("cross-ref").value.trim();
        const out = await WR.get("/api/gate/snapshot?ref=" + encodeURIComponent(ref));
        document.getElementById("cross-out").textContent = JSON.stringify(out, null, 2);
        WR.renderReadiness(document.getElementById("readiness-box"), out.readiness);
      } catch (ex) { WR.flash(ex, true); }
    };

    const bp = document.getElementById("btn-probe");
    if (bp) bp.onclick = async () => {
      try {
        const body = { hex: document.getElementById("probe-hex").value.trim() };

        const out = await WR.post("/api/wal/torn", body);
        document.getElementById("probe-out").textContent = JSON.stringify(out, null, 2);
        const detail = document.getElementById("policy-detail");
        if (detail) {
          const pages = (out.page_images || []).map((p) =>
            '<tr><td>' + (p.page_no == null ? "" : p.page_no) + "</td><td>" + WR.pageBadge(p.state) +
            "</td><td>" + (p.installable ? "可升灯" : "拒装") + "</td><td>" + (p.reason || "") + "</td></tr>"
          ).join("");
          const lamp = out.uncommitted_count
            ? '<span class="chip warn">未提交灯</span> 有 ' + out.uncommitted_count + " 张未提交影子页，脏页策略拒装"
            : '<span class="chip ok">未提交灯</span> 没有开放事务';
          detail.innerHTML = "<p>" + lamp + " · 策略状态 " + WR.chipForStatus(out.status) +
            " · 可安装 " + (out.installable_count || 0) + " 张</p>" +
            "<table><thead><tr><th>页号</th><th>页态</th><th>升灯</th><th>说明</th></tr></thead><tbody>" +
            pages + "</tbody></table>";
        }
      } catch (ex) { WR.flash(ex, true); }
    };

  }
  function start() {
    bind();
    setTimeout(async () => {
      try { await WR.boot(title); await refresh(); }
      catch (e) { WR.flash(e, true); }
    }, 50);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
