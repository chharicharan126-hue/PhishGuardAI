const MODEL = process.env.GEMINI_MODEL || "gemini-3.5-flash-lite";
const MAX_CONTENT_LENGTH = 20000;

const responseSchema = {
  type: "OBJECT",
  description: "Structured phishing and threat analysis output for PhishGuard AI.",
  properties: {
    riskScore: {
      type: "INTEGER",
      description: "Threat risk score from 0 to 100."
    },
    verdict: {
      type: "STRING",
      enum: ["Safe", "Suspicious", "Phishing"],
      description: "Verdict aligned with 0-34 Safe, 35-69 Suspicious, 70-100 Phishing."
    },
    category: {
      type: "STRING",
      description: "Short threat label, e.g., Official Domain, URL Shortener / Unverified Relay, Brand Spoofing & KYC Fraud."
    },
    summary: {
      type: "STRING",
      description: "Clear 2-3 sentence SOC threat assessment explaining why the input received this score."
    },
    indicators: {
      type: "ARRAY",
      items: { type: "STRING" },
      description: "3 to 5 specific technical or social-engineering signals found in the input."
    },
    recommendation: {
      type: "STRING",
      description: "Concise, actionable safety guidance for the user."
    }
  },
  required: ["riskScore", "verdict", "category", "summary", "indicators", "recommendation"]
};

function verdictFromScore(score) {
  if (score >= 70) return "Phishing";
  if (score >= 35) return "Suspicious";
  return "Safe";
}

function getModeInstructions(mode) {
  if (mode === "url") {
    return [
      "MODULE FOCUS: Deep URL Inspector (Lexical, Domain & Brand Analysis).",
      "- Inspect domain structure, typosquatting, brand impersonation, deceptive subdomains, risky TLDs (.xyz, .top, .click, etc.), IP addresses, and login/KYC/payment paths.",
      "- Official verified domains with HTTPS and no spoofing belong in Safe (0-34).",
      "- URL shorteners (bit.ly, tinyurl.com) or unfamiliar domains without explicit brand impersonation or credential theft belong in Suspicious (35-69).",
      "- Lookalike domains impersonating banks, UPI apps, government/postal services, or credential-harvesting paths belong in Phishing (70-100)."
    ].join("\n");
  }

  if (mode === "header") {
    return [
      "MODULE FOCUS: Email Header & SPF/DKIM/DMARC Forensics.",
      "- Evaluate SPF, DKIM, and DMARC results, plus alignment between From, Return-Path, Reply-To, and Received hops.",
      "- Passing SPF/DKIM/DMARC with aligned sender domains belongs in Safe (0-34).",
      "- SPF softfail/none, DKIM/DMARC missing/none, or third-party relay mismatches without active brand spoofing belong in Suspicious (35-69).",
      "- SPF/DKIM/DMARC failures combined with spoofed executive/bank/brand senders or urgent credential/payment lures belong in Phishing (70-100)."
    ].join("\n");
  }

  return [
    "MODULE FOCUS: SMS, WhatsApp & Email Message Analyzer (Social Engineering & Scam Lures).",
    "- Check for urgency/fear pressure, account/UPI lock threats, KYC/PAN/Aadhaar/OTP/PIN harvesting, fake refund/parcel/job offers, and suspicious links.",
    "- Standard transactional alerts with NO links, NO credential/OTP/PIN requests, and official helpline numbers belong in Safe (0-34).",
    "- Shortened/unverified links or generic delivery/offer prompts without explicit brand spoofing or credential theft belong in Suspicious (35-69).",
    "- Urgent UPI refund traps, bank PAN/KYC threats, courier customs lures, part-time task scams, or credential/PIN requests belong in Phishing (70-100)."
  ].join("\n");
}

function buildPrompt(mode, content) {
  return [
    "You are PhishGuard AI, a Security Operations Center (SOC) threat intelligence analyst.",
    "Analyze the user's input carefully and return ONLY JSON matching the requested schema.",
    "",
    "CONTINUOUS RISK CALIBRATION (NO GAPS):",
    "- 0 to 34 => Safe",
    "- 35 to 69 => Suspicious",
    "- 70 to 100 => Phishing",
    "",
    getModeInstructions(mode),
    "",
    "INPUT TO ANALYZE:",
    content
  ].join("\n");
}

function parseBody(body) {
  if (!body) return {};
  if (typeof body === "string") {
    try {
      return JSON.parse(body);
    } catch {
      return {};
    }
  }
  return body;
}

function extractErrorDetails(rawText) {
  try {
    const parsed = JSON.parse(rawText);
    return parsed?.error?.message || rawText;
  } catch {
    return rawText;
  }
}

function stripCodeFences(text) {
  return text
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();
}

export default async function handler(req, res) {
  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed. Use POST." });
  }

  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    return res.status(500).json({ error: "Server configuration error: GEMINI_API_KEY is missing." });
  }

  const { mode = "message", content } = parseBody(req.body);
  if (!content || typeof content !== "string" || !content.trim()) {
    return res.status(400).json({ error: "Please provide content to analyze." });
  }

  const trimmedContent = content.trim();
  if (trimmedContent.length > MAX_CONTENT_LENGTH) {
    return res.status(400).json({
      error: `Input exceeds maximum length of ${MAX_CONTENT_LENGTH.toLocaleString()} characters.`
    });
  }

  const normalizedMode = ["url", "message", "header"].includes(String(mode).toLowerCase())
    ? String(mode).toLowerCase()
    : "message";

  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(MODEL)}:generateContent?key=${encodeURIComponent(apiKey)}`;

  try {
    const geminiResponse = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        contents: [
          {
            role: "user",
            parts: [{ text: buildPrompt(normalizedMode, trimmedContent) }]
          }
        ],
        generationConfig: {
          temperature: 0.1,
          responseMimeType: "application/json",
          responseSchema
        }
      })
    });

    if (!geminiResponse.ok) {
      const errorText = await geminiResponse.text();
      return res.status(geminiResponse.status).json({
        error: "Gemini API request failed.",
        details: extractErrorDetails(errorText)
      });
    }

    const data = await geminiResponse.json();
    const rawText = data?.candidates?.[0]?.content?.parts
      ?.map((part) => part.text || "")
      .join("")
      .trim();

    if (!rawText) {
      return res.status(502).json({ error: "Empty analysis response from Gemini." });
    }

    const parsed = JSON.parse(stripCodeFences(rawText));
    const numericScore = Number(parsed.riskScore);
    const riskScore = Number.isFinite(numericScore)
      ? Math.max(0, Math.min(100, Math.round(numericScore)))
      : 50;

    const verdict = verdictFromScore(riskScore);

    return res.status(200).json({
      riskScore,
      verdict,
      category: typeof parsed.category === "string" && parsed.category.trim()
        ? parsed.category.trim()
        : `${verdict} Activity`,
      summary: typeof parsed.summary === "string" && parsed.summary.trim()
        ? parsed.summary.trim()
        : "Threat assessment completed.",
      indicators: Array.isArray(parsed.indicators) && parsed.indicators.length > 0
        ? parsed.indicators.map(String)
        : ["Automated analysis completed."],
      recommendation: typeof parsed.recommendation === "string" && parsed.recommendation.trim()
        ? parsed.recommendation.trim()
        : "Verify the sender or domain through an official channel before taking action."
    });
  } catch (err) {
    return res.status(500).json({
      error: "Failed to process threat analysis.",
      details: err?.message || "Unknown error"
    });
  }
}
