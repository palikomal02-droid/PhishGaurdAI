# PhishGaurdAI

Cybersecurity, AI & Digital Forensics minor project — Detect real vs. fake/phishing Gmail messages.

A production-clean, Netlify-deployable email forensics analyzer with a React + Vite + Tailwind frontend, serverless Netlify Functions backend, offline-first EML parser, and an evaluation benchmark across 6 realistic fixtures.

## Architecture

| Layer | Tech |
|-------|------|
| Frontend | React 18 + Vite + Tailwind CSS (dark SOC/forensics UI) |
| Backend | Netlify Functions (`netlify/functions/analyze.js`) |
| Styling | Tailwind CSS |
| Icons | Lucide React |
| Build | `npm run build` → `dist/` |

### Directory layout
```
mailforensics-ai/
├── netlify.toml              # Build config + /api/* → /.netlify/functions/* redirects
├── package.json
├── vite.config.js
├── tailwind.config.js
├── postcss.config.js
├── index.html
├── .env.example              # Optional LLM enrichment vars (no secrets committed)
├── README.md
├── src/
│   ├── main.jsx
│   ├── App.jsx               # Tab shell + export actions
│   ├── index.css
│   ├── lib/
│   │   ├── parser.js         # Offline RFC-822/.eml parser + SHA-256
│   │   ├── forensics.js      # Stage 1 (auth) + Stage 2 (content/IOC) detection
│   │   ├── verdict.js        # Calibrated verdicts + risk weights
│   │   └── export.js         # JSON + Markdown report export
│   ├── components/
│   │   ├── Analyzer.jsx      # Ingest, drag-drop, samples, verdict panel
│   │   ├── HeadersAuth.jsx   # SPF/DKIM/DMARC, ARC, alignment, Reply-To
│   │   ├── HopTimeline.jsx   # Received-hop reconstruction
│   │   ├── DefangedIOCs.jsx  # Defanged URLs + attachment risk
│   │   ├── CaseHistory.jsx   # localStorage case history
│   │   └── EvaluationBenchmark.jsx  # Confusion-matrix metrics over fixtures
│   └── fixtures/
│       ├── verified-gmail.eml
│       ├── forwarded-broken-spf.eml
│       ├── lookalike-phish.eml
│       ├── displayname-replyto.eml
│       ├── bec-wire.eml
│       └── compromised-gmail.eml
└── netlify/functions/
    └── analyze.js            # Serverless analyze endpoint (mirrors offline pipeline)
```

## Detection Pipeline

### 1. Ingestion & Chain of Custody
- `.eml` drag-and-drop upload or raw RFC-822 paste
- 6 built-in sample `.eml` fixtures under `src/fixtures/`
- SHA-256 hash over the **raw unmodified input**
- Case ID (`CASE-<first 8 hex>`) + UTC ingestion timestamp

### 2. Stage 1 — Cryptographic & Header Forensics
- Parse `Authentication-Results` and `ARC-Authentication-Results` for SPF / DKIM / DMARC
- Identifier alignment: visible `From` domain vs DKIM `d=` domain vs `Return-Path` domain
- Flags: `Reply-To`/`From` mismatch, missing/malformed `Message-ID`, homoglyph/punycode (`xn--`), typosquat detection, display-name spoofing
- Chronological `Received` hop timeline (hop index, relay host, IP, protocol, timestamp, delta/anomalies)

### 3. Stage 2 — Content, IOC & AI-Ready Triage
- Defangs every URL (`hxxp://`, `[.]`), compares visible anchor text vs actual `href`
- Detects urgency/authority/credential-harvesting/BEC cues
- Flags suspicious attachment MIME types and double/dangerous extensions
- Fuses Stage 1 + Stage 2 into calibrated verdicts:
  - **Likely Real** | **Suspicious / Unverified** | **Likely Fake / Phishing** | **Compromised Sender**
- Never classifies as "Likely Real" if core auth fails or sender/link domains conflict
- Surface explainable signal weights: **Auth Risk vs Content/IOC Risk** + Detection Limitations note

### 4. Views
| Tab | Purpose |
|-----|---------|
| Analyzer & Verdict | Ingest, run analysis, view verdict + risk bars + rationale |
| Headers & Auth | SPF/DKIM/DMARC, ARC, alignment, header table, raw JSON |
| Hop Timeline | Received-hop relay chain with deltas & anomalies |
| Defanged IOCs | Defanged URLs + attachment risk ratings |
| Case History | localStorage case history (client-side only) |
| Evaluation Benchmark | Run all 6 fixtures → precision, recall, F1, accuracy |

## Local Development

```bash
# Clone / create the repo
cd mailforensics-ai

# Install dependencies
npm install

# Optional: copy env example
cp .env.example .env.local   # fill in LLM keys only if you want enrichment

# Start dev server
npm run dev
# → http://localhost:5173

# Build for production
npm run build
# → dist/

# Preview production build
npm run preview
```

The analyzer works **100% offline** by default. No API key is required. The Netlify backend is optional (toggle in UI); if unreachable, the frontend falls back to the offline parser automatically.

## Netlify Deployment

1. Push this repository to GitHub.
2. In Netlify, **Add new site → Import from GitHub** → select this repo.
3. Build settings (detected automatically from `netlify.toml`):
   - Build command: `npm run build`
   - Publish directory: `dist`
   - Functions directory: `netlify/functions`
4. (Optional) Set site environment variables in Netlify UI for LLM enrichment:
   - `LLM_API_URL` and `LLM_API_KEY` (backend) — do **not** commit real keys.
5. Deploy. The `/api/* → /.netlify/functions/*` redirect is already configured in `netlify.toml`.

### netlify.toml
```toml
[build]
  command = "npm run build"
  publish = "dist"
  functions = "netlify/functions"

[[redirects]]
  from = "/api/*"
  to = "/.netlify/functions/:splat"
  status = 200

[[redirects]]
  from = "/*"
  to = "/index.html"
  status = 200
```

## Export

One-click export from the action bar:
- **JSON** — structured case data (SHA-256, headers, indicators, verdict rationale)
- **Markdown** — printable forensic report with raw SHA-256, indicators, hop timeline, rationale, and detection limitations

## Sample Fixtures (6)

| File | Scenario | Expected Verdict |
|------|----------|------------------|
| `verified-gmail.eml` | Verified Gmail receipt (SPF/DKIM/DMARC pass) | Likely Real |
| `forwarded-broken-spf.eml` | Forwarded legit mail, broken SPF, passing ARC | Suspicious / Unverified |
| `lookalike-phish.eml` | Lookalike/typosquat domain (`paypa1-security.com`) | Likely Fake / Phishing |
| `displayname-replyto.eml` | Spoofed display name + Reply-To mismatch | Likely Fake / Phishing |
| `bec-wire.eml` | BEC wire-transfer lure (auth passes, BEC cues) | Compromised Sender |
| `compromised-gmail.eml` | Compromised real `@gmail.com` sender (auth passes, BEC cues) | Compromised Sender |

## Forensic Limitations

- Offline heuristic scoring — not a substitute for a full sandbox, sandbox detonation, or external threat-intel lookup.
- SPF/DKIM/DMARC values are read from message headers and can be forged if the mail path is compromised.
- Display-name and homoglyph detection are best-effort; novel IDN homoglyphs may be missed.
- No external LLM enrichment runs unless explicitly configured; deterministic scoring is the default.
- Evaluation benchmark metrics are computed over the 6-sample fixture set only — illustrative, not production-grade.
- Case history is stored in browser `localStorage` (client-side only, cleared on cache clear).

## License

MIT — Educational / minor project use. 60c1785 (Initial commit: MailForensics AI email forensics analyzer)
