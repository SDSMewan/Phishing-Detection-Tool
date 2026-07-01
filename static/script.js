const tabs = document.querySelectorAll(".tab");
const panes = document.querySelectorAll(".tab-pane");

tabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    tabs.forEach((t) => { t.classList.remove("active"); t.setAttribute("aria-selected", "false"); });
    panes.forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    tab.setAttribute("aria-selected", "true");
    document.getElementById(`pane-${tab.dataset.tab}`).classList.add("active");
    document.getElementById("result").hidden = true;
  });
});

document.querySelectorAll(".chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    const target = chip.dataset.fill === "url" ? "url-input" : "email-input";
    document.getElementById(target).value = chip.dataset.value;
  });
});

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function renderResult(data, kind) {
  const resultSection = document.getElementById("result");
  const inner = document.getElementById("result-inner");
  const sweep = document.getElementById("sweep");

  const isSafe = data.verdict === "safe";
  const pct = Math.round(data.confidence * 100);
  const badgeIcon = isSafe ? "✓" : "⚠";

  let linksHtml = "";
  if (kind === "email" && data.links_found && data.links_found.length) {
    linksHtml = `
      <div class="links-block">
        <p class="reasons-label">Links found in message</p>
        ${data.links_found.map((l) => `
          <div class="link-row">
            <span class="link-url" title="${escapeHtml(l.input)}">${escapeHtml(l.input)}</span>
            <span class="link-tag ${l.verdict}">${l.verdict}</span>
          </div>
        `).join("")}
      </div>`;
  }

  inner.innerHTML = `
    <div class="verdict-row">
      <span class="verdict-badge ${data.verdict}">${badgeIcon} ${isSafe ? "Looks safe" : "Likely malicious"}</span>
      <span class="confidence">confidence <strong>${pct}%</strong></span>
    </div>
    <div class="meter"><div class="meter-fill ${data.verdict}" style="width:${pct}%"></div></div>
    <p class="reasons-label">Why</p>
    <ul class="reasons">
      ${data.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}
    </ul>
    ${linksHtml}
  `;

  resultSection.hidden = false;
  sweep.classList.remove("active");
  requestAnimationFrame(() => sweep.classList.add("active"));
}

async function scan(endpoint, payload, kind, btn) {
  const label = btn.querySelector(".scan-btn-label");
  const original = label.textContent;
  btn.disabled = true;
  label.textContent = "Scanning…";
  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Request failed");
    renderResult(data, kind);
  } catch (err) {
    const inner = document.getElementById("result-inner");
    document.getElementById("result").hidden = false;
    inner.innerHTML = `<p style="color:var(--danger); font-family:var(--mono); font-size:0.9rem;">Error: ${escapeHtml(err.message)}</p>`;
  } finally {
    btn.disabled = false;
    label.textContent = original;
  }
}

document.getElementById("scan-url-btn").addEventListener("click", () => {
  const url = document.getElementById("url-input").value.trim();
  if (!url) return;
  scan("/api/check-url", { url }, "url", document.getElementById("scan-url-btn"));
});

document.getElementById("scan-email-btn").addEventListener("click", () => {
  const text = document.getElementById("email-input").value.trim();
  if (!text) return;
  scan("/api/check-email", { text }, "email", document.getElementById("scan-email-btn"));
});

document.getElementById("url-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") document.getElementById("scan-url-btn").click();
});
