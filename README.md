# PhishGuard AI — Neo-Telemetry SOC

Real-time phishing, homoglyph URL, messaging scam, and email header forensic analyzer powered by Gemini AI.

## Features

- **SOC Overview**: Live threat verdict distribution (`Safe`, `Suspicious`, `Phishing`), quick Indian scam presets, and session scan audit log.
- **Deep URL Inspector**: Evaluates typosquatting, brand impersonation, deceptive subdomains, risky TLDs, IP hosts, and open redirects.
- **SMS, WhatsApp & Email Analyzer**: Detects urgency/fear lures, UPI collect traps, PAN/KYC threats, parcel fees, and part-time job scams.
- **Header & SPF Inspector**: Audits SPF, DKIM, DMARC alignment and `From` / `Return-Path` / `Reply-To` spoofing.
- **PWA Share Target**: Accepts shared links and messages directly via `manifest.json` and `sw.js`.

## Project Structure

- `index.html` — Responsive two-view SOC & scanner UI
- `style.css` — Neo-Telemetry dark SOC theme
- `app.js` — Client state, module routing, telemetry persistence, and scan orchestration
- `api/analyze.js` — Vercel serverless function calling Gemini structured JSON output
- `manifest.json` & `sw.js` — PWA metadata and service worker

## Deployment (Vercel)

1. Push this repository to GitHub and import it in Vercel.
2. Add the required environment variable in Vercel Project Settings:
   - `GEMINI_API_KEY`: Your Google Gemini API key.
   - `GEMINI_MODEL` *(optional)*: Defaults to `gemini-3.5-flash-lite`.
3. Deploy — `api/analyze.js` is automatically exposed at `/api/analyze`.
