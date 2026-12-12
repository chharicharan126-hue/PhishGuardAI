const MODULES = {
  url: {
    tag: "LEXICAL + BRAND",
    title: "Deep URL Inspector",
    label: "Enter URL to Analyze",
    placeholder: "https://sbi-yono-kyc-update-alert.xyz/login/verify-pan"
  },
  message: {
    tag: "NLP + HIGHLIGHTER",
    title: "SMS, WhatsApp & Email Analyzer",
    label: "Paste Suspicious Message",
    placeholder: "Dear Customer, your SBI YONO account will be blocked today. Update PAN immediately: http://bit.ly/3xKyc"
  },
  header: {
    tag: "SMTP FORENSICS",
    title: "Header & SPF Inspector",
    label: "Paste Raw Email Headers",
    placeholder: "Received-SPF: fail (google.com: domain of support@hdfcbank.com does not designate 185.22.1.4 as permitted sender)"
  }
};

const PRESETS = {
  upi: {
    mode: "message",
    text: "Congratulations! You received ₹4,500 Cashback on PhonePe. Enter your UPI PIN here to claim before midnight: http://upi-reward-claim.in/pay"
  },
  kyc: {
    mode: "message",
    text: "URGENT: Your HDFC Bank account will be suspended in 2 hours due to incomplete PAN KYC. Click http://hdfc-pan-verify.top to update now."
  },
  courier: {
    mode: "message",
    text: "India Post: Your parcel IN8849201 could not be delivered due to incomplete address. Pay ₹25 redelivery fee at https://indiapost-track-fee.com"
  },
  job: {
    mode: "message",
    text: "HR Manager: Earn ₹3,000–₹8,000 daily liking YouTube videos from home! Instant Telegram payout. Message wa.me/919876543210 to start."
  }
};

let currentMode = "url";
const stats = { safe: 0, suspicious: 0, phishing: 0 };

// Navigation & Drawer Elements
const sidebar = document.getElementById("sidebar");
const drawerOverlay = document.getElementById("drawerOverlay");
const viewOverview = document.getElementById("view-overview");
const viewScanner = document.getElementById("view-scanner");

function toggleDrawer(open) {
  sidebar.classList.toggle("open", open);
  drawerOverlay.classList.toggle("open", open);
}

document.getElementById("openDrawerBtn").addEventListener("click", () => toggleDrawer(true));
document.getElementById("closeDrawerBtn").addEventListener("click", () => toggleDrawer(false));
drawerOverlay.addEventListener("click", () => toggleDrawer(false));

function openOverview() {
  viewOverview.classList.add("active");
  viewScanner.classList.remove("active");
  document.getElementById("breadcrumbSection").textContent = "SOC OVERVIEW";
  document.getElementById("pageTitle").textContent = "Security Operations Overview";
  document.querySelectorAll(".nav-item").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.view === "overview");
  });
  toggleDrawer(false);
}

function openScanner(mode) {
  currentMode = mode;
  const cfg = MODULES[mode] || MODULES.url;
  document.getElementById("scannerModuleTag").textContent = cfg.tag;
  document.getElementById("scannerTitle").textContent = cfg.title;
  document.getElementById("inputLabel").textContent = cfg.label;
  document.getElementById("scanInput").placeholder = cfg.placeholder;
  document.getElementById("breadcrumbSection").textContent = cfg.tag;
  document.getElementById("pageTitle").textContent = cfg.title;

  // Clear previous input and hide old result card when switching modules
  document.getElementById("scanInput").value = "";
  document.getElementById("resultPanel").classList.add("hidden");

  viewOverview.classList.remove("active");
  viewScanner.classList.add("active");

  document.querySelectorAll(".nav-item").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.view === mode);
  });
  toggleDrawer(false);
}

document.querySelectorAll(".nav-item").forEach(btn => {
  btn.addEventListener("click", () => {
    const view = btn.dataset.view;
    if (view === "overview") openOverview();
    else openScanner(view);
  });
});

document.querySelectorAll(".module-card").forEach(card => {
  card.addEventListener("click", () => openScanner(card.dataset.openModule));
});

document.getElementById("newScanBtn").addEventListener("click", () => openScanner("url"));
document.getElementById("backOverviewBtn").addEventListener("click", openOverview);

document.querySelectorAll(".preset-chip").forEach(chip => {
  chip.addEventListener("click", () => {
    const preset = PRESETS[chip.dataset.preset];
    if (!preset) return;
    openScanner(preset.mode);
    document.getElementById("scanInput").value = preset.text;
  });
});

function updateDistribution(verdict) {
  const key = verdict.toLowerCase();
  if (stats[key] !== undefined) stats[key] += 1;
  const total = stats.safe + stats.suspicious + stats.phishing;

  document.getElementById("countSafe").textContent = stats.safe;
  document.getElementById("countSuspicious").textContent = stats.suspicious;
  document.getElementById("countPhishing").textContent = stats.phishing;

  if (total > 0) {
    document.getElementById("barSafe").style.width = `${(stats.safe / total) * 100}%`;
    document.getElementById("barSuspicious").style.width = `${(stats.suspicious / total) * 100}%`;
    document.getElementById("barPhishing").style.width = `${(stats.phishing / total) * 100}%`;
  }
}

document.getElementById("scanForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const content = document.getElementById("scanInput").value.trim();
  if (!content) return;

  const btn = document.getElementById("analyzeBtn");
  const resultPanel = document.getElementById("resultPanel");
  btn.disabled = true;
  btn.textContent = "⏳ Analyzing with Gemini AI...";

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: currentMode, content })
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || `Server error (${response.status})`);
    }

    const score = Math.max(0, Math.min(100, Number(data.riskScore ?? 0)));
    const verdict = (data.verdict || (score >= 70 ? "Phishing" : score >= 35 ? "Suspicious" : "Safe")).toUpperCase();
    const verdictClass = verdict === "PHISHING" ? "phishing" : verdict === "SUSPICIOUS" ? "suspicious" : "safe";

    document.getElementById("riskScoreValue").textContent = score;
    const ring = document.getElementById("scoreRing");
    ring.style.borderColor = `var(--${verdictClass})`;

    const badge = document.getElementById("verdictBadge");
    badge.textContent = verdict;
    badge.className = `verdict-badge ${verdictClass}`;

    document.getElementById("threatCategory").textContent = data.category || "Threat Assessment";
    document.getElementById("aiSummaryText").textContent = data.analysis || "Analysis complete.";
    document.getElementById("recommendationText").textContent = data.recommendation || "Verify sender independently before clicking links or sharing OTP/UPI PIN.";

    const list = document.getElementById("indicatorsList");
    list.innerHTML = "";
    (data.indicators || []).forEach(item => {
      const li = document.createElement("li");
      li.textContent = item;
      list.appendChild(li);
    });

    updateDistribution(verdictClass);
    resultPanel.classList.remove("hidden");
    resultPanel.scrollIntoView({ behavior: "smooth" });
  } catch (err) {
    alert(`Scan failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "🔍 Run Gemini AI Threat Scan";
  }
});
