export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const geminiKey = process.env.GEMINI_API_KEY;
  if (!geminiKey) {
    return res.status(500).json({ error: "Missing GEMINI_API_KEY in environment variables." });
  }

  const { mode, content, heuristicResult } = req.body;
  let vtSummary = null;

  const vtKey = process.env.VT_API_KEY;
  if (vtKey && mode === "url") {
    try {
      const normalized = /^https?:\/\//i.test(content.trim()) ? content.trim() : `http://${content.trim()}`;
      const urlObj = new URL(normalized);
      const host = urlObj.hostname;
      if (host && !/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        const vtRes = await fetch(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(host)}`, {
          headers: { "x-apikey": vtKey }
        });
        if (vtRes.ok) {
          const vtJson = await vtRes.json();
          const stats = vtJson?.data?.attributes?.last_analysis_stats;
          if (stats) {
            vtSummary = {
              domain: host,
              malicious: stats.malicious || 0,
              suspicious: stats.suspicious || 0,
              harmless: stats.harmless || 0
            };
          }
        }
      }
    } catch {
      vtSummary = null;
    }
  }

  const prompt = `You are PhishGuard AI, an expert cybersecurity and social-engineering analyst.
Analyze this ${mode} artifact.

Client heuristic pre-analysis:
${JSON.stringify(heuristicResult)}

VirusTotal domain reputation (if queried):
${JSON.stringify(vtSummary)}

Target content:
"""
${content}
"""

Return ONLY valid JSON (no markdown fences) with this exact schema:
{
  "verdict": "SAFE" | "SUSPICIOUS" | "PHISHING",
  "aiRiskScore": <integer 0 to 100>,
  "summary": "<clear 2-sentence explanation of findings and attacker intent>",
  "signals": ["<specific indicator 1>", "<specific indicator 2>"],
  "suspiciousPhrases": ["<exact short substring from the target content that looks manipulative or suspicious, up to 5>"],
  "pillars": {
    "lexical": "<short status>",
    "social": "<short status>",
    "auth": "<short status>",
    "action": "ALLOW" | "MANUAL REVIEW" | "BLOCK & QUARANTINE"
  },
  "recommendation": "<concise actionable remediation step>"
}`;

  try {
    const response = await fetch(
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": geminiKey
        },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: {
            responseMimeType: "application/json",
            temperature: 0.2
          }
        })
      }
    );

    const data = await response.json();
    const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!rawText) {
      return res.status(502).json({ error: "Empty response from Gemini API", details: data });
    }

    const parsed = JSON.parse(rawText);
    return res.status(200).json({ ...parsed, vtSummary });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
      }
