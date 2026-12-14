const MODULES = {
  url: {
    tag: "LEXICAL + BRAND",
    title: "Deep URL Inspector",
    label: "Enter URL to Analyze",
    placeholder: "https://sbi-yono-kyc-update-alert.xyz/login/verify-pan",
    samples: {
      phishing: "https://sbi-yono-kyc-update-alert.xyz/login/verify-pan?redirect=http://185.22.1.4/auth",
      safe: "https://www.onlinesbi.sbi/"
    }
  },
  message: {
    tag: "NLP + HIGHLIGHTER",
    title: "SMS, WhatsApp & Email Analyzer",
    label: "Paste Suspicious Message",
    placeholder: "Dear Customer, your SBI YONO account will be blocked today. Update PAN immediately: http://bit.ly/3xKyc",
    samples: {
      phishing: "URGENT: Your HDFC Bank account will be suspended in 2 hours due to incomplete PAN KYC. Click http://hdfc-pan-verify.top to update now.",
      safe: "HDFC Bank: Rs. 1,250.00 debited from A/c **4821 on 14-Dec-26 at UPI/Swiggy. Not you? Call official toll-free 18002026161."
    }
  },
  header: {
    tag: "SMTP FORENSICS",
    title: "Header & SPF Inspector",
    label: "Paste Raw Email Headers",
    placeholder: "Received-SPF: fail (google.com: domain of support@hdfcbank.com does not designate 185.22.1.4 as permitted sender)",
    samples: {
      phishing: "Return-Path: <bounce@mailer-spoof.xyz>\nFrom: HDFC Security <support@hdfcbank-alert.com>\nReply-To: verify-desk88@gmail.com\nAuthentication-Results: spf=fail dkim=fail dmarc=fail",
      safe: "Return-Path: <noreply@github.com>\nFrom: GitHub <noreply@github.com>\nAuthentication-Results: mx.google.com; dkim=pass header.i=@github.com; spf=pass; dmarc=pass"
    }
  }
};

const PRESETS = {
  upi: {
    mode: "message",
    text: "Congratulations! You received Rs. 4,500 Cashback on PhonePe. Enter your UPI PIN here to claim before midnight: http://upi-reward-claim.in/pay"
  },
  kyc: {
    mode: "message",
    text: "URGENT: Your HDFC Bank account will be suspended in 2 hours due to incomplete PAN KYC. Click http://hdfc-pan-verify.top to update now."
  },
  courier: {
    mode: "message",
    text: "India Post: Your parcel IN8849201 could not be delivered due to incomplete address. Pay Rs. 25 redelivery fee at https://indiapost-track-fee.com"
  },
  job: {
    mode: "message",
    text: "HR Manager: Earn Rs. 3,000-Rs. 8,000 daily liking YouTube videos from home! Instant Telegram payout. Message wa.me/919876543210 to start."
  }
};

const STORAGE_KEYS = {
  stats: "phishguard_stats_v1",
  history: "phishguard_history_v1"
};
const MAX_HISTORY_ITEMS = 15;

let currentMode = "url";
let lastReport = null;
let stats = loadStoredStats();
let history = loadStoredHistory();

const viewOverview = document.getElementById("view-overview");
const viewScanner = document.getElementById("view-scanner");
const scanInput = document.getElementById("scanInput");
const resultPanel = document.getElementById("resultPanel");
const errorBanner = document.getElementById("errorBanner");

function loadStoredStats() {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.stats);
    if (!raw) return { safe: 0, suspicious: 0, phishing: 0 };
    const parsed = JSON.parse(raw);
    return {
      safe: Math.max(0, Number(parsed.safe) || 0),
      suspicious: Math.max(0, Number(parsed.suspicious) || 0),
      phishing: Math.max(0, Number(parsed.phishing) || 0)
    };
  } catch {
    return { safe: 0, suspicious: 0, phishing: 0 };
  }
}

function loadStoredHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.history);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.slice(0, MAX_HISTORY_ITEMS) : [];
  } catch {
    return [];
  }
}

function persistState() {
  try {
    localStorage.setItem(STORAGE_KEYS.stats, JSON.stringify(stats));
    localStorage.setItem(STORAGE_KEYS.history, JSON.stringify(history));
  } catch {
    // Ignore storage quota / private mode failures
  }
}

function showError(message) {
  errorBanner.textContent = message;
  errorBanner.classList.remove("hidden");
}

function clearError() {
  errorBanner.textContent = "";
  errorBanner.classList.add("hidden");
}

function updateCharCounter() {
  const count = scanInput.value.length;
  document.getElementById("charCount").textContent = `${count.toLocaleString()} chars`;
}

function renderDistribution() {
  const total = stats.safe + stats.suspicious + stats.phishing;
  document.getElementById("countSafe").textContent = stats.safe;
  document.getElementById("countSuspicious").textContent = stats.suspicious;
  document.getElementById("countPhishing").textContent = stats.phishing;
  document.getElementById("totalScansPill").textContent = `${total} ${total === 1 ? "SCAN" : "SCANS"}`;
  document.getElementById("resetStatsBtn").classList.toggle("hidden", total === 0);

  if (total === 0) {
    document.getElementById("barSafe").style.width = "0%";
    document.getElementById("barSuspicious").style.width = "0%";
    document.getElementById("barPhishing").style.width = "0%";
    return;
  }

  document.getElementById("barSafe").style.width = `${(stats.safe / total) * 100}%`;
  document.getElementById("barSuspicious").style.width = `${(stats.suspicious / total) * 100}%`;
  document.getElementById("barPhishing").style.width = `${(stats.phishing / total) * 100}%`;
}

function renderHistory() {
  const list = document.getElementById("historyList");
  const empty = document.getElementById("historyEmpty");
  const clearBtn = document.getElementById("clearHistoryBtn");

  list.innerHTML = "";
  if (history.length === 0) {
    list.classList.add("hidden");
    empty.classList.remove("hidden");
    clearBtn.classList.add("hidden");
    return;
  }

  list.classList.remove("hidden");
  empty.classList.add("hidden");
  clearBtn.classList.remove("hidden");

  history.forEach((entry) => {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "history-item";

    const meta = document.createElement("div");
    meta.className = "history-meta";

    const preview = document.createElement("div");
    preview.className = "history-preview";
    preview.textContent = entry.content;

    const sub = document.createElement("div");
    sub.className = "history-sub";
    sub.textContent = `${entry.mode.toUpperCase()} • ${entry.category} • ${entry.timestamp}`;

    meta.appendChild(preview);
    meta.appendChild(sub);

    const badge = document.createElement("span");
    badge.className = `history-score ${entry.verdictClass}`;
    badge.textContent = `${entry.riskScore}/100 ${entry.verdict}`;

    btn.appendChild(meta);
    btn.appendChild(badge);
    btn.addEventListener("click", () => {
      openScanner(entry.mode);
      scanInput.value = entry.content;
      updateCharCounter();
      renderResult(entry);
    });

    li.appendChild(btn);
    list.appendChild(li);
  });
}

function openOverview() {
  viewOverview.classList.add("active");
  viewScanner.classList.remove("active");
  document.getElementById("breadcrumbSection").textContent = "SOC OVERVIEW";
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === "overview");
  });
}

function openScanner(mode, preserveInput = false) {
  currentMode = MODULES[mode] ? mode : "url";
  const cfg = MODULES[currentMode];

  document.getElementById("scannerModuleTag").textContent = cfg.tag;
  document.getElementById("scannerTitle").textContent = cfg.title;
  document.getElementById("inputLabel").textContent = cfg.label;
  scanInput.placeholder = cfg.placeholder;
  document.getElementById("breadcrumbSection").textContent = cfg.tag;

  document.getElementById("scannerPresets").classList.toggle("hidden", currentMode !== "message");

  if (!preserveInput) {
    scanInput.value = "";
    updateCharCounter();
  }

  clearError();
  resultPanel.classList.add("hidden");

  viewOverview.classList.remove("active");
  viewScanner.classList.add("active");

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === currentMode);
  });
  document.querySelectorAll(".mode-tab").forEach((tab) => {
    tab.classList.toggle("active", tab.dataset.mode === currentMode);
  });
}

function renderResult(data) {
  const score = Math.max(0, Math.min(100, Number(data.riskScore ?? 0)));
  const verdictText = (data.verdict || (score >= 70 ? "Phishing" : score >= 35 ? "Suspicious" : "Safe")).toUpperCase();
  const verdictClass = verdictText === "PHISHING" ? "phishing" : verdictText === "SUSPICIOUS" ? "suspicious" : "safe";

  document.getElementById("riskScoreValue").textContent = score;
  const ring = document.getElementById("scoreRing");
  ring.className = `score-ring ${verdictClass}`;

  const badge = document.getElementById("verdictBadge");
  badge.textContent = verdictText;
  badge.className = `verdict-badge ${verdictClass}`;

  document.getElementById("threatCategory").textContent = data.category || "Threat Assessment";
  document.getElementById("aiSummaryText").textContent = data.summary || data.analysis || "Analysis complete.";
  document.getElementById("recommendationText").textContent =
    data.recommendation || "Verify sender independently before clicking links or sharing OTP/UPI PIN.";

  const list = document.getElementById("indicatorsList");
  list.innerHTML = "";
  (data.indicators || []).forEach((item) => {
    const li = document.createElement("li");
    li.textContent = item;
    list.appendChild(li);
  });

  lastReport = {
    mode: currentMode,
    content: scanInput.value.trim(),
    riskScore: score,
    verdict: verdictText,
    verdictClass,
    category: data.category || "Threat Assessment",
    summary: data.summary || data.analysis || "Analysis complete.",
    indicators: Array.isArray(data.indicators) ? data.indicators : [],
    recommendation: data.recommendation || ""
  };

  resultPanel.classList.remove("hidden");
  resultPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function recordScan(report) {
  if (stats[report.verdictClass] !== undefined) {
    stats[report.verdictClass] += 1;
  }

  history.unshift({
    ...report,
    timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
  });
  history = history.slice(0, MAX_HISTORY_ITEMS);

  persistState();
  renderDistribution();
  renderHistory();
}

// Navigation & Buttons
document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => {
    const view = btn.dataset.view;
    if (view === "overview") openOverview();
    else openScanner(view);
  });
});

document.querySelectorAll(".mode-tab").forEach((tab) => {
  tab.addEventListener("click", () => openScanner(tab.dataset.mode));
});

document.querySelectorAll(".module-card").forEach((card) => {
  card.addEventListener("click", () => openScanner(card.dataset.openModule));
});

document.getElementById("newScanBtn").addEventListener("click", () => openScanner("url"));
document.getElementById("backOverviewBtn").addEventListener("click", openOverview);

document.querySelectorAll(".preset-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    const preset = PRESETS[chip.dataset.preset];
    if (!preset) return;
    openScanner(preset.mode);
    scanInput.value = preset.text;
    updateCharCounter();
    scanInput.focus();
  });
});

document.getElementById("loadPhishSampleBtn").addEventListener("click", () => {
  scanInput.value = MODULES[currentMode].samples.phishing;
  updateCharCounter();
  clearError();
});

document.getElementById("loadSafeSampleBtn").addEventListener("click", () => {
  scanInput.value = MODULES[currentMode].samples.safe;
  updateCharCounter();
  clearError();
});

document.getElementById("clearInputBtn").addEventListener("click", () => {
  scanInput.value = "";
  updateCharCounter();
  clearError();
  resultPanel.classList.add("hidden");
  scanInput.focus();
});

document.getElementById("scanAnotherBtn").addEventListener("click", () => {
  scanInput.value = "";
  updateCharCounter();
  clearError();
  resultPanel.classList.add("hidden");
  scanInput.focus();
});

document.getElementById("resetStatsBtn").addEventListener("click", () => {
  stats = { safe: 0, suspicious: 0, phishing: 0 };
  persistState();
  renderDistribution();
});

document.getElementById("clearHistoryBtn").addEventListener("click", () => {
  history = [];
  persistState();
  renderHistory();
});

document.getElementById("copyReportBtn").addEventListener("click", async () => {
  if (!lastReport) return;
  const copyBtn = document.getElementById("copyReportBtn");
  const reportText = [
    `PhishGuard AI Threat Report`,
    `Module: ${lastReport.mode.toUpperCase()}`,
    `Verdict: ${lastReport.verdict} (${lastReport.riskScore}/100)`,
    `Category: ${lastReport.category}`,
    `Summary: ${lastReport.summary}`,
    `Indicators:\n- ${lastReport.indicators.join("\n- ")}`,
    `Recommendation: ${lastReport.recommendation}`
  ].join("\n\n");

  try {
    await navigator.clipboard.writeText(reportText);
    copyBtn.textContent = "Copied!";
    setTimeout(() => {
      copyBtn.textContent = "Copy Threat Report";
    }, 1800);
  } catch {
    showError("Unable to copy report automatically in this browser.");
  }
});

scanInput.addEventListener("input", updateCharCounter);

document.getElementById("scanForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const content = scanInput.value.trim();
  if (!content) {
    showError("Please enter a URL, message, or email header before scanning.");
    return;
  }

  clearError();
  const btn = document.getElementById("analyzeBtn");
  btn.disabled = true;
  btn.textContent = "Analyzing with Gemini AI...";

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: currentMode, content })
    });

    let data = {};
    try {
      data = await response.json();
    } catch {
      throw new Error(`Unexpected response from server (${response.status}).`);
    }

    if (!response.ok) {
      const detail = data.details ? ` — ${data.details}` : "";
      throw new Error(`${data.error || `Server error (${response.status})`}${detail}`);
    }

    renderResult(data);
    recordScan(lastReport);
  } catch (err) {
    showError(`Scan failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Run Gemini AI Threat Scan";
  }
});

function handleShareTargetParams() {
  const params = new URLSearchParams(window.location.search);
  const sharedUrl = params.get("url");
  const sharedText = params.get("text");
  const sharedTitle = params.get("title");
  const combined = [sharedTitle, sharedText, sharedUrl].filter(Boolean).join("\n").trim();

  if (!combined) return;

  const isUrlOnly = Boolean(sharedUrl && !sharedText && !sharedTitle);
  openScanner(isUrlOnly ? "url" : "message", true);
  scanInput.value = isUrlOnly ? sharedUrl.trim() : combined;
  updateCharCounter();
}

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  });
}

renderDistribution();
renderHistory();
updateCharCounter();
handleShareTargetParams();
