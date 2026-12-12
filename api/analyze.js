export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    return res.status(500).json({ error: "GEMINI_API_KEY is not configured in Vercel Environment Variables." });
  }

  try {
    const { mode = "url", content = "" } = req.body || {};
    if (!content.trim()) {
      return res.status(400).json({ error: "No URL, message, or header provided." });
    }

    const prompt = `You are a cybersecurity SOC analyst in PhishGuard AI. Analyze the following ${mode} submission for phishing, scam, brand impersonation, UPI/KYC/courier fraud, or header spoofing.

Return ONLY valid JSON with this exact structure (no markdown fences):
{
  "riskScore": <integer 0 to 100>,
  "verdict": "<Safe | Suspicious | Phishing>",
  "category": "<short category e.g. UPI Refund Scam, Brand Spoofing, Legitimate Domain>",
  "analysis": "<2-3 clear sentences explaining why this is safe or malicious>",
  "indicators": ["<specific signal 1>", "<specific signal 2>", "<specific signal 3>"],
  "recommendation": "<1 clear actionable safety step>"
}

Submission (${mode}):
${content}`;

    const geminiRes = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: {
            temperature: 0.2,
            responseMimeType: "application/json"
          }
        })
      }
    );

    const raw = await geminiRes.json();
    if (!geminiRes.ok) {
      const msg = raw?.error?.message || "Gemini API request failed";
      return res.status(502).json({ error: msg });
    }

    const text = raw?.candidates?.[0]?.content?.parts?.[0]?.text || "{}";
    const parsed = JSON.parse(text);

    return res.status(200).json({
      riskScore: parsed.riskScore ?? 50,
      verdict: parsed.verdict || "Suspicious",
      category: parsed.category || "AI Threat Analysis",
      analysis: parsed.analysis || "Analysis completed.",
      indicators: Array.isArray(parsed.indicators) ? parsed.indicators : [],
      recommendation: parsed.recommendation || "Exercise caution before interacting with this content."
    });
  } catch (error) {
    return res.status(500).json({ error: error.message || "Internal server error during analysis" });
  }
}
