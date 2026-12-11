let currentMode = "url";
let scanHistory = [];
let lastReport = null;

const KNOWN_BRANDS = [
  "google", "microsoft", "apple", "amazon", "paypal", "netflix",
  "sbi", "hdfc", "icici", "axis", "rbi", "github", "instagram", "whatsapp", "linkedin"
];

const SAMPLES = {
  url: {
    phish: "http://192.168.1.45/paypa1-secure-login/verify-account.php?redirect=https://evil-auth.xyz/token",
    safe: "https://github.com/trending"
  },
  message: {
    phish: "URGENT SBI ALERT: Your YONO NetBanking & UPI access will be blocked tonight at 9:30 PM due to expired PAN KYC. Update immediately at http://sbi-kyc-verify24x7.com/login to avoid permanent account freeze.",
    safe: "Hi team, reminder that our weekly project sync starts at 4:00 PM IST in the main lab."
  },
  header: {
    phish: "Return-Path: <bounce@mailer-spoof.xyz>\nFrom: Microsoft Security <support@micr0soft-verify.com>\nReply-To: verify-desk88@gmail.com\nAuthentication-Results: spf=fail dkim=fail dmarc=fail",
    safe: "Return-Path: <noreply@github.com>\nFrom: GitHub <noreply@github.com>\nAuthentication-Results: spf=pass dkim=pass dmarc=pass"
  }
};

const INDIAN_SCAM_PRESETS = {
  upi: "Dear Customer, Rs. 4,850.00 has been credited to your UPI ID by mistake from +91-98490XXXXX. Kindly approve the refund link http://upi-reversal-npci.xyz/claim and enter your UPI PIN within 15 mins to return the excess amount.",
  kyc: "URGENT SBI ALERT: Your YONO NetBanking & UPI access will be blocked tonight at 9:30 PM due to expired PAN KYC. Update immediately at http://sbi-kyc-verify24x7.com/login to avoid permanent account freeze.",
  courier: "India Post: Your parcel (IN88492011IN) could not be delivered due to incomplete street address. Confirm your address & pay Rs. 12 redelivery fee within 12 hrs at http://rb.gy/indpost-track-kyc or parcel will be returned.",
  job: "Hello! Selected for Amazon & YouTube Part-Time WFH Role. Earn Rs. 3,000 - Rs. 6,500 daily simply by liking videos & rating hotels from mobile! No experience needed. Join HR desk now: https://wa.me/919123456789?text=TASK_VIP"
};

function showToast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  setTimeout(() => t.classList.add("hidden"), 2600);
}

// Sidebar & Mobile Drawer
const sidebar = document.getElementById("sidebar");
const backdrop = document.getElementById("sidebar-backdrop");
document.getElementById("menu-toggle").addEventListener("click", () => {
  sidebar.classList.add("open");
  backdrop.classList.remove("hidden");
});
backdrop.addEventListener("click", () => {
  sidebar.classList.remove("open");
  backdrop.classList.add("hidden");
});
document.getElementById("collapse-btn").addEventListener("click", () => {
  sidebar.classList.toggle("collapsed");
});

// Unified View & Mode Router
function navigateTo(view, mode = null) {
  sidebar.classList.remove("open");
  backdrop.classList.add("hidden");

  document.querySelectorAll(".nav-item").forEach((b) => {
    const match = b.dataset.view === view && (!mode || b.dataset.mode === mode);
    b.classList.toggle("active", match);
  });

  document.querySelectorAll(".view-section").forEach((s) => s.classList.add("hidden"));
  document.getElementById(`view-${view}`).classList.remove("hidden");

  if (view === "dashboard") {
    document.getElementById("breadcrumb").textContent = "PHISHGUARD / SOC OVERVIEW";
    document.getElementById("view-title").textContent = "Security Operations Overview";
  } else if (view === "scanner") {
    switchScannerMode(mode || currentMode);
  } else if (view === "history") {
    document.getElementById("breadcrumb").textContent = "PHISHGUARD / AUDIT TELEMETRY";
    document.getElementById("view-title").textContent = "Session Audit Log & JSON Export";
  } else if (view === "simulator") {
    document.getElementById("breadcrumb").textContent = "PHISHGUARD / AWARENESS LAB";
    document.getElementById("view-title").textContent = "Interactive Phishing Simulator";
  } else if (view === "matrix") {
    document.getElementById("breadcrumb").textContent = "PHISHGUARD / ARCHITECTURE";
    document.getElementById("view-title").textContent = "Hybrid Detection Engine Specs";
  }
}

function switchScannerMode(mode) {
  currentMode = mode;
  document.querySelectorAll(".mode-pill").forEach((p) => {
    p.classList.toggle("active", p.dataset.switchMode === mode);
  });
  document.querySelectorAll(".nav-item[data-view='scanner']").forEach((n) => {
    n.classList.toggle("active", n.dataset.mode === mode);
  });

  const meta = {
    url: ["PHISHGUARD / URL INSPECTOR", "Deep URL & Brand Inspector", "TARGET URL / ENDPOINT", "https://account-verification-alert.com/auth/login"],
    message: ["PHISHGUARD / NLP ANALYZER", "NLP SMS, WhatsApp & Email Analyzer", "SUSPICIOUS MESSAGE / EML TEXT", "Paste suspicious SMS, WhatsApp, or email body..."],
    header: ["PHISHGUARD / SMTP FORENSICS", "Email Header & SPF/DKIM Forensics", "RAW SMTP HEADERS", "Paste Return-Path, Reply-To, and Authentication-Results..."]
  }[mode];

  document.getElementById("breadcrumb").textContent = meta[0];
  document.getElementById("view-title").textContent = meta[1];
  document.getElementById("input-label").textContent = meta[2];
  const input = document.getElementById("target-input");
  input.placeholder = meta[3];
  input.value = "";
  updateCharCounter();

  document.getElementById("highlight-box").classList.add("hidden");
  document.getElementById("result-panel").classList.add("hidden");
  document.getElementById("result-empty").classList.remove("hidden");
}

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => navigateTo(btn.dataset.view, btn.dataset.mode || null));
});
document.querySelectorAll(".mod-card").forEach((card) => {
  card.addEventListener("click", () => navigateTo("scanner", card.dataset.launch));
});
document.querySelectorAll(".mode-pill").forEach((pill) => {
  pill.addEventListener("click", () => switchScannerMode(pill.dataset.switchMode));
});
document.getElementById("quick-scan-cta").addEventListener("click", () => navigateTo("scanner", "url"));
document.getElementById("dash-view-all").addEventListener("click", () => navigateTo("history"));

// Result Sub-Tabs
document.querySelectorAll(".res-tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".res-tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    document.querySelectorAll(".rtab-pane").forEach((p) => p.classList.add("hidden"));
    document.getElementById(`rtab-${tab.dataset.rtab}`).classList.remove("hidden");
  });
});

// Command Palette
const cmdModal = document.getElementById("cmd-modal");
document.getElementById("cmd-trigger").addEventListener("click", () => cmdModal.classList.remove("hidden"));
document.getElementById("cmd-close").addEventListener("click", () => cmdModal.classList.add("hidden"));
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    cmdModal.classList.toggle("hidden");
  } else if (e.key === "Escape") {
    cmdModal.classList.add("hidden");
  }
});

function runPresetScan(mode, text) {
  navigateTo("scanner", mode);
  const input = document.getElementById("target-input");
  input.value = text;
  updateCharCounter();
  document.getElementById("scan-btn").click();
}

document.querySelectorAll(".cmd-item").forEach((item) => {
  item.addEventListener("click", () => {
    cmdModal.classList.add("hidden");
    const cmd = item.dataset.cmd;
    if (cmd === "demo-url") runPresetScan("url", SAMPLES.url.phish);
    else if (cmd === "demo-upi") runPresetScan("message", INDIAN_SCAM_PRESETS.upi);
    else if (cmd === "demo-kyc") runPresetScan("message", INDIAN_SCAM_PRESETS.kyc);
    else if (cmd === "demo-courier") runPresetScan("message", INDIAN_SCAM_PRESETS.courier);
    else if (cmd === "demo-job") runPresetScan("message", INDIAN_SCAM_PRESETS.job);
    else if (cmd === "demo-header") runPresetScan("header", SAMPLES.header.phish);
    else if (cmd === "goto-sim") navigateTo("simulator");
    else if (cmd === "goto-dash") navigateTo("dashboard");
  });
});

document.querySelectorAll("[data-in-preset]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const presetText = INDIAN_SCAM_PRESETS[btn.dataset.inPreset];
    if (presetText) runPresetScan("message", presetText);
  });
});

// Input & Sample Helpers
const targetInput = document.getElementById("target-input");
function updateCharCounter() {
  document.getElementById("char-counter").textContent = `${targetInput.value.length} characters • Hybrid Heuristic + Gemini Pipeline`;
}
targetInput.addEventListener("input", updateCharCounter);

document.getElementById("sample-phish-btn").addEventListener("click", () => {
  targetInput.value = SAMPLES[currentMode].phish;
  updateCharCounter();
});
document.getElementById("sample-safe-btn").addEventListener("click", () => {
  targetInput.value = SAMPLES[currentMode].safe;
  updateCharCounter();
});
document.getElementById("clear-btn").addEventListener("click", () => {
  targetInput.value = "";
  updateCharCounter();
  document.getElementById("highlight-box").classList.add("hidden");
});

// Heuristics Engine
function shannonEntropy(str) {
  if (!str) return 0;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  return Object.values(freq).reduce((sum, c) => sum - (c / str.length) * Math.log2(c / str.length), 0);
}
function normalizeLeet(s) {
  return s.toLowerCase().replace(/0/g, "o").replace(/1/g, "i").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t");
}

function runAdvancedHeuristics(rawText, mode) {
  const contributions = [];
  let score = 0;
  const addFlag = (label, pts) => {
    if (!contributions.some((c) => c.label === label)) {
      contributions.push({ label, pts });
      score += pts;
    }
  };

  const urlMatches = rawText.match(/https?:\/\/[^\s"'<>]+/gi) || [];
  const candidateUrls = mode === "url" ? [rawText.trim(), ...urlMatches] : urlMatches;

  for (const u of [...new Set(candidateUrls)]) {
    if (/^http:\/\//i.test(u)) addFlag("Unencrypted HTTP transport (no TLS)", 14);
    if (/\b\d{1,3}(\.\d{1,3}){3}\b/.test(u)) addFlag("Raw IPv4 host address instead of domain", 25);
    if (/@/.test(u)) addFlag("'@' credential/redirect obfuscation character", 22);
    if (/(bit\.ly|tinyurl\.com|t\.co|rb\.gy|cutt\.ly)/i.test(u)) addFlag("URL shortener masking destination", 16);
    if (/xn--/i.test(u)) addFlag("Punycode (IDN) internationalized domain", 20);
    if (u.length > 75) addFlag(`Excessive URL length (${u.length} chars)`, 10);

    try {
      const parsedUrl = new URL(/^https?:\/\//i.test(u) ? u : `http://${u}`);
      const host = parsedUrl.hostname.toLowerCase();
      if (host.split(".").length >= 4) addFlag("Deep subdomain nesting (4+ labels)", 12);
      if ((host.match(/-/g) || []).length >= 2) addFlag("Multiple hyphens in hostname", 12);
      if (/\.(xyz|top|click|gq|tk|ml|ga|cf|zip|mov)$/i.test(host)) addFlag("High-abuse top-level domain (TLD)", 14);
      if (shannonEntropy(host) > 3.8) addFlag(`High hostname entropy (${shannonEntropy(host).toFixed(2)})`, 12);

      const norm = normalizeLeet(host);
      for (const brand of KNOWN_BRANDS) {
        if (norm.includes(brand) && !host.endsWith(`.${brand}.com`) && host !== `${brand}.com`) {
          addFlag(`Brand lookalike / homoglyph targeting "${brand}"`, 24);
          break;
        }
      }
      for (const [, val] of parsedUrl.searchParams.entries()) {
        if (/^https?:\/\//i.test(val)) {
          addFlag("Open redirect nested URL parameter", 18);
          break;
        }
      }
    } catch {
      if (mode === "url") addFlag("Malformed URL syntax", 12);
    }
  }

  if (/(urgent|immediately|within \d+ (hours?|hrs?|mins?)|suspended|blocked|freeze|locked|kyc|pan|upi pin|refund link|redelivery fee|earn rs|liking videos|part-time|otp|password|verify account|penalty)/i.test(rawText)) {
    addFlag("Coercive urgency / Indian UPI, KYC, courier or task-scam lure", 24);
  }
  if (mode === "header" || /authentication-results:|spf=|dkim=|dmarc=/i.test(rawText)) {
    if (/spf=fail|spf=softfail/i.test(rawText)) addFlag("SPF sender policy failure", 24);
    if (/dkim=fail|dkim=none/i.test(rawText)) addFlag("DKIM cryptographic signature missing/failed", 22);
    if (/dmarc=fail/i.test(rawText)) addFlag("DMARC domain alignment failure", 24);
    const fromM = rawText.match(/from:.*<([^>]+)>/i);
    const replyM = rawText.match(/reply-to:.*<([^>]+)>/i);
    if (fromM && replyM && fromM[1].toLowerCase() !== replyM[1].toLowerCase()) {
      addFlag("Reply-To spoofing mismatch vs From header", 18);
    }
  }

  return {
    heuristicScore: Math.min(score, 100),
    flags: contributions.map((c) => c.label),
    contributions
  };
}

function renderHighlightedText(text, phrases = []) {
  const box = document.getElementById("highlight-box");
  const clean = phrases.filter((p) => typeof p === "string" && p.trim().length >= 3);
  if (!clean.length) {
    box.classList.add("hidden");
    return;
  }
  const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const re = new RegExp(`(${clean.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})`, "gi");
  box.innerHTML = `<div class="highlight-title">🔎 INLINE SUSPICIOUS PHRASE HIGHLIGHTER</div><div class="highlight-body">${esc(text).replace(re, `<mark class="phish-mark">$1</mark>`)}</div>`;
  box.classList.remove("hidden");
}

function updateGauge(score, verdict) {
  const circle = document.getElementById("gauge-fill");
  circle.style.strokeDashoffset = 314 - (Math.min(100, Math.max(0, score)) / 100) * 314;
  circle.style.stroke = { SAFE: "#10b981", SUSPICIOUS: "#f59e0b", PHISHING: "#ef4444" }[verdict] || "#38bdf8";
  document.getElementById("risk-score-num").textContent = score;
}

// Execute Threat Scan
document.getElementById("scan-btn").addEventListener("click", async () => {
  const content = targetInput.value.trim();
  if (!content) return showToast("⚠️ Enter a URL, message, or header first.");

  const scanBtn = document.getElementById("scan-btn");
  const beam = document.getElementById("scan-beam");
  scanBtn.disabled = true;
  beam.classList.remove("hidden");

  const t0 = performance.now();
  const heuristicResult = runAdvancedHeuristics(content, currentMode);

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: currentMode, content, heuristicResult })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Scan failed");

    const elapsed = ((performance.now() - t0) / 1000).toFixed(2);
    let finalScore = Math.round(heuristicResult.heuristicScore * 0.45 + (data.aiRiskScore ?? 50) * 0.55);
    if (data.vtSummary && (data.vtSummary.malicious > 0 || data.vtSummary.suspicious > 1)) {
      finalScore = Math.max(finalScore, 85);
    }

    const verdict = data.verdict || (finalScore >= 70 ? "PHISHING" : finalScore >= 35 ? "SUSPICIOUS" : "SAFE");
    const allSignals = [...new Set([...heuristicResult.flags, ...(data.signals || [])])];

    document.getElementById("result-empty").classList.add("hidden");
    document.getElementById("result-panel").classList.remove("hidden");

    const badge = document.getElementById("verdict-badge");
    badge.textContent = verdict;
    badge.className = `verdict-pill ${verdict}`;
    document.getElementById("scan-latency").textContent = `${elapsed}s`;
    document.getElementById("ai-summary").textContent = data.summary || "";
    document.getElementById("recommendation").textContent = data.recommendation || "";
    updateGauge(finalScore, verdict);

    document.getElementById("pillar-lexical").textContent = data.pillars?.lexical || `${heuristicResult.flags.length} Signals`;
    document.getElementById("pillar-social").textContent = data.pillars?.social || "Evaluated";
    document.getElementById("pillar-auth").textContent = data.pillars?.auth || (data.vtSummary ? `VT: ${data.vtSummary.malicious} hits` : "Verified");
    document.getElementById("pillar-action").textContent = data.pillars?.action || (verdict === "PHISHING" ? "BLOCK & QUARANTINE" : verdict === "SUSPICIOUS" ? "MANUAL REVIEW" : "ALLOW");

    const list = document.getElementById("signals-list");
    list.innerHTML = "";
    (allSignals.length ? allSignals : ["No malicious indicators detected."]).forEach((s) => {
      const li = document.createElement("li");
      li.textContent = s;
      list.appendChild(li);
    });

    renderHighlightedText(content, data.suspiciousPhrases || []);

    const weightItems = [
      ...heuristicResult.contributions.map((c) => ({ label: `[Heuristic] ${c.label}`, pts: c.pts })),
      { label: "[Gemini AI] Neural Semantic Risk Assessment", pts: Math.round((data.aiRiskScore ?? 0) * 0.55) }
    ];
    document.getElementById("weight-bars").innerHTML = weightItems.map((w) => `
      <div class="weight-row">
        <div class="weight-head"><span>${w.label}</span><strong>+${w.pts} pts</strong></div>
        <div class="weight-track"><div class="weight-fill" style="width:${Math.min(100, w.pts * 1.6)}%"></div></div>
      </div>
    `).join("");

    lastReport = {
      timestamp: new Date().toISOString(),
      latencySeconds: Number(elapsed),
      mode: currentMode,
      verdict,
      finalScore,
      heuristicScore: heuristicResult.heuristicScore,
      aiRiskScore: data.aiRiskScore,
      virusTotal: data.vtSummary || "Not configured",
      target: content,
      signals: allSignals,
      summary: data.summary,
      recommendation: data.recommendation
    };

    document.getElementById("json-viewer").textContent = JSON.stringify(lastReport, null, 2);
    recordHistory(lastReport);
    showToast(`Scan complete: ${verdict} (${finalScore}/100)`);
  } catch (err) {
    showToast("❌ " + err.message);
  } finally {
    scanBtn.disabled = false;
    beam.classList.add("hidden");
  }
});

// Reports & History Sync
function downloadJson(data, filename) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

document.getElementById("copy-report-btn").addEventListener("click", () => {
  if (!lastReport) return;
  navigator.clipboard.writeText(JSON.stringify(lastReport, null, 2));
  showToast("📋 SOC JSON report copied to clipboard!");
});
document.getElementById("download-single-btn").addEventListener("click", () => {
  if (lastReport) downloadJson(lastReport, `phishguard-${lastReport.verdict.toLowerCase()}.json`);
});
document.getElementById("download-json-btn").addEventListener("click", () => {
  downloadJson(scanHistory, "phishguard-session-audit.json");
});

function recordHistory(item) {
  scanHistory.unshift(item);
  const total = scanHistory.length;
  const phishCnt = scanHistory.filter((h) => h.verdict === "PHISHING").length;
  const suspCnt = scanHistory.filter((h) => h.verdict === "SUSPICIOUS").length;
  const safeCnt = scanHistory.filter((h) => h.verdict === "SAFE").length;
  const avgRisk = Math.round(scanHistory.reduce((s, h) => s + h.finalScore, 0) / total);
  const avgLat = (scanHistory.reduce((s, h) => s + h.latencySeconds, 0) / total).toFixed(2) + "s";

  document.getElementById("nav-history-count").textContent = total;
  document.getElementById("kpi-total").textContent = total;
  document.getElementById("kpi-threats").textContent = phishCnt + suspCnt;
  document.getElementById("kpi-avg-risk").innerHTML = `${avgRisk}<small>/100</small>`;
  document.getElementById("kpi-latency").textContent = avgLat;

  document.getElementById("cnt-safe").textContent = safeCnt;
  document.getElementById("cnt-susp").textContent = suspCnt;
  document.getElementById("cnt-phish").textContent = phishCnt;
  document.getElementById("bar-safe").style.width = `${(safeCnt / total) * 100}%`;
  document.getElementById("bar-suspicious").style.width = `${(suspCnt / total) * 100}%`;
  document.getElementById("bar-phishing").style.width = `${(phishCnt / total) * 100}%`;

  const renderRow = (h) => `
    <div class="history-item">
      <div style="min-width:0;">
        <span class="verdict-pill ${h.verdict}">${h.verdict} (${h.finalScore})</span>
        <strong style="margin-left:8px;font-size:0.74rem;text-transform:uppercase;">${h.mode}</strong>
        <div class="history-target">${h.target}</div>
      </div>
      <span class="latency-tag">${new Date(h.timestamp).toLocaleTimeString()}</span>
    </div>
  `;

  document.getElementById("history-container").innerHTML = scanHistory.map(renderRow).join("");
  document.getElementById("dash-recent-feed").innerHTML = scanHistory.slice(0, 4).map(renderRow).join("");
}

document.getElementById("clear-history-btn").addEventListener("click", () => {
  scanHistory = [];
  ["nav-history-count", "kpi-total", "kpi-threats", "cnt-safe", "cnt-susp", "cnt-phish"].forEach((id) => {
    document.getElementById(id).textContent = "0";
  });
  document.getElementById("kpi-avg-risk").innerHTML = `0<small>/100</small>`;
  document.getElementById("kpi-latency").textContent = "—";
  document.getElementById("bar-safe").style.width = "100%";
  document.getElementById("bar-suspicious").style.width = "0%";
  document.getElementById("bar-phishing").style.width = "0%";
  document.getElementById("history-container").innerHTML = `<p class="muted-empty">No scans recorded in this session yet.</p>`;
  document.getElementById("dash-recent-feed").innerHTML = `<p class="muted-empty">No scans yet. Click a module or <strong>+ New Scan</strong> to test an artifact.</p>`;
  showToast("Logs cleared.");
});

// Interactive Phishing Simulator
const SIM_CASES = [
  { channel: "SMS / MOBILE", prompt: "IndiaPost: Your parcel is held at hub due to incomplete address. Confirm details within 12 hrs at http://rb.gy/ind-post-kyc", isPhish: true, why: "Uses a URL shortener (rb.gy) + artificial 12-hour urgency to harvest personal/card details." },
  { channel: "CORPORATE EMAIL", prompt: "From: IT Helpdesk <noreply@company-sso.com> — Reminder: Scheduled maintenance on our internal Git portal tonight from 11 PM to 12 AM. No action required.", isPhish: false, why: "Informational notice with no credential link, no coercion, and legitimate domain structure." },
  { channel: "BANKING ALERT", prompt: "Dear Customer, your SBI YONO access will expire today. Update PAN immediately at http://192.168.14.9/sbi-pan-verify", isPhish: true, why: "Raw IPv4 address + HTTP + urgent KYC/PAN threat is a classic credential-harvesting attack." },
  { channel: "GITHUB SECURITY", prompt: "From: GitHub <noreply@github.com> (SPF: PASS, DKIM: PASS) — A new SSH key was added to your account. If this was you, you can safely ignore this email.", isPhish: false, why: "Valid authentication headers (SPF/DKIM pass) and standard security notification without phishing links." }
];

let simIdx = 0;
let simScore = 0;
let simTotal = 0;
let simStreak = 0;
let simAnswered = false;

function renderSimCase() {
  simAnswered = false;
  const item = SIM_CASES[simIdx % SIM_CASES.length];
  document.getElementById("sim-channel").textContent = `CHANNEL: ${item.channel}`;
  document.getElementById("sim-prompt").textContent = item.prompt;
  document.getElementById("sim-feedback").classList.add("hidden");
}

document.querySelectorAll(".sim-answer").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (simAnswered) return;
    simAnswered = true;
    const item = SIM_CASES[simIdx % SIM_CASES.length];
    const correct = (btn.dataset.guess === "phish") === item.isPhish;
    simTotal += 1;
    if (correct) {
      simScore += 1;
      simStreak += 1;
    } else {
      simStreak = 0;
    }
    document.getElementById("sim-score").textContent = simScore;
    document.getElementById("sim-total").textContent = simTotal;
    document.getElementById("sim-streak").textContent = simStreak;

    const fb = document.getElementById("sim-feedback");
    fb.innerHTML = `<strong>${correct ? "✅ Spot On!" : "❌ Caught by the Lure!"}</strong> ${item.why}`;
    fb.classList.remove("hidden");
  });
});

document.getElementById("sim-next-btn").addEventListener("click", () => {
  simIdx += 1;
  renderSimCase();
});

renderSimCase();

// Register PWA Service Worker & Handle Android Share-Sheet Payloads
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("./sw.js").catch(() => {});
}

window.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const sharedText = [params.get("title"), params.get("text"), params.get("url")]
    .filter(Boolean)
    .join(" ")
    .trim();

  if (sharedText) {
    const isPureUrl = /^https?:\/\/\S+$/i.test(sharedText);
    runPresetScan(isPureUrl ? "url" : "message", sharedText);
  }
});
