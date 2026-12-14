
const MODEL = process.env.GEMINI_MODEL || "gemini-3.5-flash-lite";
const MAX_CONTENT_LENGTH = 20000;

const responseSchema = {
  type: "OBJECT",
  properties: {
    riskScore: { type: "INTEGER" },
    verdict: {
      type: "STRING",
      enum: ["Safe", "Suspicious", "Phishing"]
    },
    category: { type: "STRING" },
    summary: { type: "STRING" },
    indicators: {
      type: "ARRAY",
      items: { type: "STRING" }
    },
    recommendation: { type: "STRING" }
  },
  required: [
    "riskScore",
    "verdict",
    "category",
    "summary",
    "indicators",
    "recommendation"
  ]
};

function verdictFromScore(score) {
  if (score >= 70) return "Phishing";
  if (score >= 35) return "Suspicious";
  return "Safe";
}

function getModeInstructions(mode) {
  if (mode === "url") {
    return [
      "MODULE FOCUS: Deep URL Inspector.",
      "- Inspect typosquatting, deceptive subdomains, risky TLDs, IP addresses and brand impersonation.",
      "- Verified official domains without suspicious activity should be Safe.",
      "- Unverified links and URL shorteners should generally be Suspicious.",
      "- Confirmed credential theft and brand impersonation should be Phishing."
    ].join("\n");
  }

  if (mode === "header") {
    return [
      "MODULE FOCUS: Email Header Forensics.",
      "- Examine SPF, DKIM, DMARC, From, Reply-To, Return-Path and Received headers.",
      "- Authentication failures are warnings, NOT automatic proof of phishing.",
      "- A legitimate sender may use third-party email services.",
      "- SPF failure alone must never produce a Phishing verdict.",
      "- DKIM failure alone must never produce a Phishing verdict.",
      "- DMARC failure alone must never produce a Phishing verdict.",
      "- Missing authentication records alone must never produce a Phishing verdict.",
      "- Consider sender alignment, spoofing, suspicious links and credential theft.",
      "- Multiple authentication failures without other suspicious evidence should normally remain Safe or Suspicious.",
      "- Phishing requires stronger evidence such as impersonation, malicious links or credential/payment harvesting."
    ].join("\n");
  }

  return [
    "MODULE FOCUS: SMS, WhatsApp & Email Message Analyzer.",
    "- Check urgency, fear pressure, UPI scams, OTP/PIN harvesting and suspicious links.",
    "- Normal transactional messages without suspicious requests should be Safe.",
    "- Unverified links should generally be Suspicious.",
    "- Confirmed credential theft, payment scams and impersonation should be Phishing."
  ].join("\n");
}

function buildPrompt(mode, content) {
  return [
    "You are PhishGuard AI, a cybersecurity SOC analyst.",
    "Analyze the input carefully and return ONLY JSON.",
    "",
    "RISK CALIBRATION:",
    "- 0-34: Safe",
    "- 35-69: Suspicious",
    "- 70-100: Phishing",
    "",
    getModeInstructions(mode),
    "",
    "IMPORTANT: Do not classify an email as phishing based only on SPF, DKIM or DMARC failures.",
    "Evaluate all available evidence together.",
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

// Extract authentication results from raw email headers.
function getAuthResult(content, type) {
  const regex = new RegExp(
    "\\b" + type + "\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror)",
    "i"
  );

  const match = content.match(regex);
  return match ? match[1].toLowerCase() : "unknown";
}

// Extract email domains.
function getEmailDomain(value) {
  const match = value.match(
    /[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/i
  );

  return match ? match[1].toLowerCase() : null;
}

// Calculate a separate risk score for email headers.
function calculateHeaderRisk(content, aiScore) {
  const text = content.toLowerCase();

  const spf = getAuthResult(content, "spf");
  const dkim = getAuthResult(content, "dkim");
  const dmarc = getAuthResult(content, "dmarc");

  let ruleScore = 0;
  const indicators = [];

  // Authentication results: warnings, not automatic phishing.
  if (spf === "fail") {
    ruleScore += 9;
    indicators.push("SPF authentication failed.");
  } else if (spf === "softfail") {
    ruleScore += 5;
    indicators.push("SPF softfail detected.");
  } else if (spf === "pass") {
    indicators.push("SPF authentication passed.");
  }

  if (dkim === "fail") {
    ruleScore += 9;
    indicators.push("DKIM signature verification failed.");
  } else if (dkim === "pass") {
    indicators.push("DKIM authentication passed.");
  }

  if (dmarc === "fail") {
    ruleScore += 10;
    indicators.push("DMARC authentication failed.");
  } else if (dmarc === "pass") {
    indicators.push("DMARC authentication passed.");
  }

  // Compare sender domains when both headers are available.
  const fromMatch = content.match(
    /^from:.*$/im
  );

  const replyMatch = content.match(
    /^reply-to:.*$/im
  );

  const returnMatch = content.match(
    /^return-path:.*$/im
  );

  const fromDomain = fromMatch
    ? getEmailDomain(fromMatch[0])
    : null;

  const replyDomain = replyMatch
    ? getEmailDomain(replyMatch[0])
    : null;

  const returnDomain = returnMatch
    ? getEmailDomain(returnMatch[0])
    : null;

  if (
    fromDomain &&
    replyDomain &&
    fromDomain !== replyDomain
  ) {
    ruleScore += 12;
    indicators.push("From and Reply-To domains do not match.");
  }

  if (
    fromDomain &&
    returnDomain &&
    fromDomain !== returnDomain
  ) {
    ruleScore += 5;
    indicators.push("From and Return-Path domains differ; check relay alignment.");
  }

  // Look for suspicious content and requests.
  const credentialRequest =
    /\b(password|otp|one.time.password|pin|cvv|login credentials|verify your account)\b/i
      .test(content);

  const paymentRequest =
    /\b(send payment|transfer money|pay immediately|upi collect|bank details)\b/i
      .test(content);

  const urgency =
    /\b(urgent|immediately|account suspended|account blocked|act now|expires today)\b/i
      .test(content);

  const suspiciousLinks =
    /\b(bit\.ly|tinyurl\.com|is\.gd|cutt\.ly)\b/i
      .test(content) ||
    /https?:\/\/[^\s]*\.(xyz|top|click|work)(\/|\b)/i
      .test(content);

  if (credentialRequest) {
    ruleScore += 22;
    indicators.push("Possible request for sensitive credentials or OTP.");
  }

  if (paymentRequest) {
    ruleScore += 22;
    indicators.push("Possible suspicious payment or financial request.");
  }

  if (urgency) {
    ruleScore += 7;
    indicators.push("Urgent or pressure-based language detected.");
  }

  if (suspiciousLinks) {
    ruleScore += 18;
    indicators.push("Potentially suspicious URL detected.");
  }

  // Authentication failures alone have limited influence.
  // Higher AI influence is allowed when independent threat signals exist.
  const hasIndependentThreat =
    credentialRequest ||
    paymentRequest ||
    suspiciousLinks ||
    (fromDomain && replyDomain && fromDomain !== replyDomain);

  const aiLimit = hasIndependentThreat ? 80 : 40;

  const calibratedAI = Math.min(
    Math.max(Number(aiScore) || 0, 0),
    aiLimit
  );

  const finalScore = Math.max(
    0,
    Math.min(
      100,
      Math.round(calibratedAI * 0.35 + ruleScore * 0.65)
    )
  );

  if (indicators.length === 0) {
    indicators.push("No obvious email-header authentication problems detected.");
  }

  return {
    riskScore: finalScore,
    verdict: verdictFromScore(finalScore),
    indicators
  };
}

export default async function handler(req, res) {
  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed. Use POST."
    });
  }

  const apiKey = process.env.GEMINI_API_KEY;

  if (!apiKey) {
    return res.status(500).json({
      error: "Server configuration error: GEMINI_API_KEY is missing."
    });
  }

  const { mode = "message", content } = parseBody(req.body);

  if (
    !content ||
    typeof content !== "string" ||
    !content.trim()
  ) {
    return res.status(400).json({
      error: "Please provide content to analyze."
    });
  }

  const trimmedContent = content.trim();

  if (trimmedContent.length > MAX_CONTENT_LENGTH) {
    return res.status(400).json({
      error: `Input exceeds maximum length of ${MAX_CONTENT_LENGTH.toLocaleString()} characters.`
    });
  }

  const normalizedMode = ["url", "message", "header"].includes(
    String(mode).toLowerCase()
  )
    ? String(mode).toLowerCase()
    : "message";

  const endpoint =
    `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(MODEL)}:generateContent?key=${encodeURIComponent(apiKey)}`;

  try {
    const geminiResponse = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        contents: [
          {
            role: "user",
            parts: [
              {
                text: buildPrompt(normalizedMode, trimmedContent)
              }
            ]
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
      return res.status(502).json({
        error: "Empty analysis response from Gemini."
      });
    }

    const parsed = JSON.parse(stripCodeFences(rawText));

    const numericScore = Number(parsed.riskScore);

    const aiScore = Number.isFinite(numericScore)
      ? Math.max(0, Math.min(100, Math.round(numericScore)))
      : 50;

    let riskScore;
    let verdict;
    let indicators;

    if (normalizedMode === "header") {
      const headerResult = calculateHeaderRisk(
        trimmedContent,
        aiScore
      );

      riskScore = headerResult.riskScore;
      verdict = headerResult.verdict;

      indicators = [
        ...new Set([
          ...headerResult.indicators,
          ...(Array.isArray(parsed.indicators)
            ? parsed.indicators.map(String)
            : [])
        ])
      ].slice(0, 5);
    } else {
      riskScore = aiScore;
      verdict = verdictFromScore(riskScore);

      indicators = Array.isArray(parsed.indicators)
        ? parsed.indicators.map(String).slice(0, 5)
        : ["Automated analysis completed."];
    }

    return res.status(200).json({
      riskScore,
      verdict,

      category:
        typeof parsed.category === "string" &&
        parsed.category.trim()
          ? parsed.category.trim()
          : `${verdict} Activity`,

      summary:
        typeof parsed.summary === "string" &&
        parsed.summary.trim()
          ? parsed.summary.trim()
          : "Threat assessment completed.",

      indicators:
        indicators.length > 0
          ? indicators
          : ["Automated analysis completed."],

      recommendation:
        typeof parsed.recommendation === "string" &&
        parsed.recommendation.trim()
          ? parsed.recommendation.trim()
          : "Verify the sender through an official channel before taking action."
    });

  } catch (err) {
    return res.status(500).json({
      error: "Failed to process threat analysis.",
      details: err?.message || "Unknown error"
    });
  }
}
