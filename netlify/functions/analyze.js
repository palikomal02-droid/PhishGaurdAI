/**
 * MailForensics AI — Netlify Function: /api/analyze
 * Serverless endpoint that mirrors the offline forensic pipeline.
 * Works without any API key; optional LLM enrichment via env vars.
 */

const { TextEncoder } = require('util'); // not used in edge; kept for clarity

export default async (req, res) => {
  // Enable CORS for local dev
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    res.end();
    return;
  }

  if (req.method !== 'POST') {
    res.statusCode = 405;
    res.end(JSON.stringify({ error: 'Method not allowed' }));
    return;
  }

  try {
    const { raw } = JSON.parse(req.body || '{}');
    if (typeof raw !== 'string') {
      res.statusCode = 400;
      res.end(JSON.stringify({ error: 'Missing "raw" string' }));
      return;
    }

    const result = await runPipeline(raw);
    res.statusCode = 200;
    res.end(JSON.stringify(result));
  } catch (err) {
    res.statusCode = 500;
    res.end(JSON.stringify({ error: err.message || 'Analysis failed' }));
  }
};

async function runPipeline(raw) {
  const parsed = parseEml(raw);
  const sha = await sha256Async(raw);
  const caseId = 'CASE-' + sha.slice(0, 8).toUpperCase();
  const ingestionTs = new Date().toISOString();

  const stage1 = computeStage1Signals(parsed, parsed.arcAuthResults);
  const stage2 = computeStage2Signals(parsed.textBody, parsed.htmlBody, parsed.urls, parsed.attachments);
  const verdict = calibrateVerdict(stage1, stage2, parsed);

  // Optional LLM enrichment (only if key present) — non-blocking, best-effort
  let enrichment = null;
  try {
    enrichment = await maybeEnrich(raw, verdict);
  } catch (e) {
    // ignore enrichment failures
  }

  return {
    caseId,
    ingestionTs,
    sha256: sha,
    from: parsed.from,
    to: parsed.to,
    replyTo: parsed.replyTo,
    returnPath: parsed.returnPath,
    messageId: parsed.messageId,
    date: parsed.date,
    subject: parsed.subject,
    displayName: parsed.displayName || '',
    spf: stage1.spf,
    dkim: stage1.dkim,
    dmarc: stage1.dmarc,
    arcSpf: stage1.arcSpf,
    arcDkim: stage1.arcDkim,
    arcDmarc: stage1.arcDmarc,
    fromDomain: stage1.fromDomain,
    dkimDomain: stage1.dkimDomain,
    returnPathDomain: stage1.returnPathDomain,
    alignmentDkim: stage1.alignmentDkim,
    alignmentReturnPath: stage1.alignmentReturnPath,
    replyToMismatch: stage1.replyToMismatch,
    punycodeFrom: stage1.punycodeFrom,
    typosquatFrom: stage1.typosquatFrom,
    displayNameSpoof: stage1.displayNameSpoof,
    missingMessageId: stage1.missingMessageId,
    malformedMessageId: stage1.malformedMessageId,
    ...verdict,
    urls: parsed.urls.map((u) => ({
      ...u,
      defanged: u.original.replace(/^https?:\/\//i, 'hxxp://').replace(/\./g, '[.]'),
      host: (u.original.match(/:\/\/([^/\s?#]+)/) || [])[1] || '—',
    })),
    attachments: parsed.attachments,
    headers: parsed.headers,
    receivedList: parsed.receivedList,
    rawLength: raw.length,
    source: enrichment ? 'backend+llm' : 'backend',
    enrichment,
  };
}

// --- Minimal self-contained parser + forensics (mirrors src/lib) ---

function parseEml(raw) {
  const normalized = raw.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  let headerBlock = normalized;
  let body = '';
  const blankLineIdx = normalized.indexOf('\n\n');
  if (blankLineIdx !== -1) {
    headerBlock = normalized.slice(0, blankLineIdx);
    body = normalized.slice(blankLineIdx + 2);
  } else {
    const idx = normalized.indexOf('\n');
    if (idx !== -1) {
      headerBlock = normalized.slice(0, idx);
      body = normalized.slice(idx + 1);
    }
  }
  const headers = parseHeaders(headerBlock);
  const lowerHeaders = {};
  Object.entries(headers).forEach(([k, v]) => { lowerHeaders[k.toLowerCase()] = v; });

  const from = headers.From || '';
  const to = headers.To || '';
  const replyTo = headers['Reply-To'] || headers['reply-to'] || '';
  const returnPath = headers['Return-Path'] || headers['return-path'] || '';
  const messageId = headers['Message-ID'] || headers['message-id'] || '';
  const date = headers.Date || headers.date || '';
  const subject = headers.Subject || headers.subject || '';
  const authResults = headers['Authentication-Results'] || headers['authentication-results'] || '';
  const arcAuthResults = headers['ARC-Authentication-Results'] || headers['arc-authentication-results'] || '';
  const receivedRaw = headers.Received || headers.received || '';
  const receivedList = Array.isArray(receivedRaw) ? receivedRaw : [receivedRaw].filter(Boolean);
  const contentType = headers['Content-Type'] || headers['content-type'] || '';
  const cte = headers['Content-Transfer-Encoding'] || headers['content-transfer-encoding'] || '';

  const textBody = extractTextBody(body, contentType, cte);
  const htmlBody = extractHtmlBody(body, contentType, cte);
  const urls = extractUrls(textBody + '\n' + htmlBody);
  const attachments = extractAttachments(body, contentType);

  return { raw, headers, lowerHeaders, from, to, replyTo, returnPath, messageId, date, subject,
    authResults, arcAuthResults, receivedList, contentType, contentTransferEncoding: cte,
    body, textBody, htmlBody, urls, attachments };
}

function parseHeaders(headerBlock) {
  const headers = {};
  const lines = headerBlock.split('\n');
  let currentKey = null, currentVal = [];
  const flush = () => {
    if (currentKey) {
      const key = currentKey.trim();
      const val = currentVal.join(' ').trim();
      if (headers[key] === undefined) headers[key] = val;
      else if (Array.isArray(headers[key])) headers[key].push(val);
      else headers[key] = [headers[key], val];
    }
    currentKey = null; currentVal = [];
  };
  for (const line of lines) {
    if (/^[\t ]/.test(line)) { if (currentKey) currentVal.push(line.trim()); }
    else if (line.trim() === '') { flush(); }
    else { flush(); const ci = line.indexOf(':'); if (ci === -1) continue; currentKey = line.slice(0, ci); currentVal = [line.slice(ci + 1)]; }
  }
  flush();
  return headers;
}

function extractTextBody(body, ct, cte) {
  if (!body) return '';
  if (/multipart/i.test(ct)) return stripHtmlTags(body);
  const decoded = decodeCte(body, cte);
  return /text\/html/i.test(ct) ? stripHtmlTags(decoded) : decoded;
}
function extractHtmlBody(body, ct, cte) {
  if (!body) return '';
  if (!/multipart/i.test(ct) && /text\/html/i.test(ct)) return decodeCte(body, cte);
  const m = body.match(/<html[\s\S]*<\/html>|<body[\s\S]*<\/body>/i);
  return m ? m[0] : '';
}
function stripHtmlTags(html) {
  return html.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ').replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>').replace(/&quot;/gi, '"').replace(/&#39;/gi, "'").replace(/\s+/g, ' ').trim();
}
function decodeCte(text, cte) {
  if (!cte) return text;
  const l = cte.toLowerCase().trim();
  if (l === 'base64') { try { return atob(text.replace(/\s/g, '')); } catch (e) { return text; } }
  if (l === 'quoted-printable' || l === 'quotedprintable') return quotedPrintableDecode(text);
  return text;
}
function quotedPrintableDecode(text) {
  return text.replace(/=\r?\n/g, '').replace(/=([0-9A-Fa-f]{2})/g, (m, hex) => { try { return decodeURIComponent('%' + hex); } catch (e) { return m; } });
}
function extractUrls(text) {
  if (!text) return [];
  const re = /(?:https?:\/\/|hxxp:\/\/|hxxps:\/\/)[^\s<>"'()]+/gi;
  const matches = [...text.matchAll(re)]; const seen = new Set(); const urls = [];
  for (const m of matches) { let u = m[0]; const norm = u.replace(/^hxxps?/i, (s) => s.replace('xx','t')); if (seen.has(norm)) continue; seen.add(norm); urls.push({ original: u, normalized: norm, href: norm }); }
  return urls;
}
function extractAttachments(body, ct) {
  const attachments = []; if (!body) return attachments;
  const bm = ct.match(/boundary="?([^";\s]+)"?/);
  if (!bm) return attachments;
  const parts = body.split(`--${bm[1]}`);
  for (const part of parts) {
    if (part.trim() === '' || part.trim() === '--') continue;
    const fm = part.match(/filename="?([^";\n]+)"?/i);
    const cm = part.match(/Content-Type:\s*([^\n;]+)/i);
    const em = part.match(/Content-Transfer-Encoding:\s*([^\n]+)/i);
    if (fm) attachments.push({ filename: fm[1].trim(), contentType: cm ? cm[1].trim() : 'application/octet-stream', transferEncoding: em ? em[1].trim() : '7bit', size: part.length });
  }
  return attachments;
}
function extractDomain(s) {
  if (!s) return null;
  const m = s.match(/<([^>]+)>/) || s.match(/([^\s<@]+@[^\s<@>]+)/);
  const addr = m ? m[1] : s.trim();
  const at = addr.lastIndexOf('@');
  return at === -1 ? null : addr.slice(at + 1).toLowerCase();
}
function extractDisplayName(fromHeader) {
  if (!fromHeader) return '';
  const m = fromHeader.match(/^([^<]+)</);
  return m ? m[1].trim().replace(/"/g, '') : '';
}
async function sha256Async(str) {
  const msgBuf = new TextEncoder().encode(str);
  const buf = await crypto.subtle.digest('SHA-256', msgBuf);
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

const TYPO_TARGETS = ['gmail.com','google.com','yahoo.com','outlook.com','microsoft.com','paypal.com','apple.com','facebook.com','netflix.com','amazon.com','bankofamerica.com','chase.com'];
const BEC_CUES = ['wire transfer','urgent payment','invoice','payment due','account update','vendor change','new bank account','routing number','ACH','immediately','confidential','discreet'];
const URGENCY_CUES = ['urgent','immediate','act now','within 24 hours','expires','suspended','locked','verify now','action required','final notice'];
const AUTHORITY_CUES = ['it department','security team','administrator','help desk','microsoft support','google team','account security','compliance','audit'];
const CREDENTIAL_CUES = ['password','sign in','login','credentials','verify your account','account verification','two-factor','2fa','authentication','reset your password'];

function parseAuthResults(ar) {
  const out = { spf: null, dkim: null, dmarc: null };
  if (!ar) return out;
  const l = ar.toLowerCase();
  const m1 = l.match(/spf=([a-z0-9-]+)/i); if (m1) out.spf = m1[1];
  const m2 = l.match(/dkim=([a-z0-9-]+)/i); if (m2) out.dkim = m2[1];
  const m3 = l.match(/dmarc=([a-z0-9-]+)/i); if (m3) out.dmarc = m3[1];
  return out;
}
function parseArcResults(ar) { return parseAuthResults(ar); }
function isPunycode(d) { return !!d && /^xn--/.test(d.toLowerCase()); }
function levenshtein(a, b) {
  const m = a.length, n = b.length; const dp = Array.from({ length: m + 1 }, (_, i) => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++) dp[i][j] = a[i-1] === b[j-1] ? dp[i-1][j-1] : 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
  return dp[m][n];
}
function looksLikeTyposquat(domain) {
  if (!domain) return false;
  const d = domain.toLowerCase();
  for (const target of TYPO_TARGETS) {
    if (levenshtein(d, target) <= 2 && d !== target && d.includes(target.slice(0, 4))) return true;
    if (d.replace(/[^a-z0-9.-]/g, '') === target.replace(/[^a-z0-9.-]/g, '') && d !== target) return true;
  }
  return false;
}
function parseReceivedHops(receivedList) {
  const hops = []; if (!receivedList || receivedList.length === 0) return hops;
  const ordered = [...receivedList].reverse(); let prevTs = null;
  for (let i = 0; i < ordered.length; i++) {
    const raw = ordered[i]; const hop = { index: i + 1, raw, relay: null, ip: null, domain: null, protocol: null, timestamp: null, delta: null, anomaly: false };
    const fm = raw.match(/from\s+([^\s;(]+)(?:\s*\(([^)]*)\))?/i);
    if (fm) { hop.relay = fm[1]; const ipm = raw.match(/\[([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)\]/); if (ipm) hop.ip = ipm[1]; }
    const pm = raw.match(/\bwith\s+([A-Za-z0-9.-]+)/i); if (pm) hop.protocol = pm[1];
    const tm = raw.match(/;\s*(.+)$/); if (tm) { hop.timestamp = tm[1].trim(); const d = new Date(hop.timestamp); if (!isNaN(d.getTime())) { if (prevTs) hop.delta = Math.round((d.getTime() - prevTs.getTime()) / 1000); prevTs = d; if (hop.delta !== undefined && (hop.delta < 0 || hop.delta > 86400)) hop.anomaly = true; } }
    hops.push(hop);
  }
  return hops;
}
function computeStage1Signals(parsed, arc) {
  const fromDomain = extractDomain(parsed.from);
  const returnPathDomain = extractDomain(parsed.returnPath);
  const displayName = extractDisplayName(parsed.from);
  const auth = parseAuthResults(parsed.authResults);
  const arcAuth = parseAuthResults(parsed.arcAuthResults || arc || '');
  const spf = auth.spf || arcAuth.spf;
  const dkim = auth.dkim || arcAuth.dkim;
  const dmarc = auth.dmarc || arcAuth.dmarc;
  const dkimD = extractDkimD(parsed.authResults) || extractDkimD(parsed.arcAuthResults || arc || '');
  const alignmentDkim = dkimD && fromDomain ? dkimD.toLowerCase() === fromDomain.toLowerCase() : null;
  const alignmentReturnPath = returnPathDomain && fromDomain ? returnPathDomain.toLowerCase() === fromDomain.toLowerCase() : null;
  const replyToMismatch = parsed.replyTo && fromDomain && extractDomain(parsed.replyTo) && extractDomain(parsed.replyTo).toLowerCase() !== fromDomain.toLowerCase();
  const missingMessageId = !parsed.messageId || parsed.messageId.trim() === '';
  const malformedMessageId = parsed.messageId && !/<[^@]+@[^>]+>/.test(parsed.messageId);
  const punycodeFrom = fromDomain ? isPunycode(fromDomain) : false;
  const typosquatFrom = fromDomain ? looksLikeTyposquat(fromDomain) : false;
  const displayNameSpoof = displayName && fromDomain ? displayNameSpoofsBrand(displayName, fromDomain) : false;
  let authRisk = 0; const reasons = [];
  if (spf === 'fail' || spf === 'softfail') { authRisk += 30; reasons.push(`SPF ${spf}`); }
  else if (spf === 'neutral' || spf === 'none') { authRisk += 15; reasons.push(`SPF ${spf}`); }
  if (dkim === 'fail') { authRisk += 25; reasons.push('DKIM fail'); }
  else if (dkim === 'neutral' || dkim === 'none') { authRisk += 10; reasons.push(`DKIM ${dkim}`); }
  if (dmarc === 'fail') { authRisk += 25; reasons.push('DMARC fail'); }
  else if (dmarc === 'neutral' || dmarc === 'none') { authRisk += 10; reasons.push(`DMARC ${dmarc}`); }
  if (alignmentDkim === false) { authRisk += 15; reasons.push('DKIM/domain misalignment'); }
  if (alignmentReturnPath === false) { authRisk += 10; reasons.push('Return-Path/domain misalignment'); }
  if (replyToMismatch) { authRisk += 15; reasons.push('Reply-To mismatch'); }
  if (missingMessageId) { authRisk += 10; reasons.push('Missing Message-ID'); }
  if (malformedMessageId) { authRisk += 10; reasons.push('Malformed Message-ID'); }
  if (punycodeFrom) { authRisk += 20; reasons.push('Punycode/IDN From domain'); }
  if (typosquatFrom) { authRisk += 25; reasons.push('Typosquat From domain'); }
  if (displayNameSpoof) { authRisk += 15; reasons.push('Display-name spoof'); }
  return { authRisk: Math.min(100, authRisk), authReasons: reasons, spf, dkim, dmarc,
    arcSpf: arcAuth.spf, arcDkim: arcAuth.dkim, arcDmarc: arcAuth.dmarc,
    fromDomain, dkimDomain: null, returnPathDomain, displayName,
    alignmentDkim, alignmentReturnPath, replyToMismatch, missingMessageId, malformedMessageId,
    punycodeFrom, typosquatFrom, displayNameSpoof };
}
function extractDkimD(h) { if (!h) return null; const m = h.match(/dkim=([a-z0-9.-]+)/i) || h.match(/d=([a-z0-9.-]+)/i); return m ? m[1] : null; }
function displayNameSpoofsBrand(dn, domain) {
  const brands = ['paypal','microsoft','google','apple','amazon','netflix','facebook','bank of america','chase','yahoo','outlook','dhl','fedex'];
  const d = dn.toLowerCase(), dom = domain.toLowerCase();
  for (const b of brands) if (d.includes(b) && !dom.includes(b)) return true;
  return false;
}
function computeStage2Signals(tb, hb, urls, attachments) {
  const text = (tb || '') + ' ' + (hb || ''); const lower = text.toLowerCase();
  const cues = {
    urgency: URGENCY_CUES.filter((c) => lower.includes(c)),
    authority: AUTHORITY_CUES.filter((c) => lower.includes(c)),
    credential: CREDENTIAL_CUES.filter((c) => lower.includes(c)),
    bec: BEC_CUES.filter((c) => lower.includes(c)),
  };
  const contentRisk = Math.min(100, cues.urgency.length * 12 + cues.authority.length * 10 + cues.credential.length * 15 + cues.bec.length * 18);
  const iocRisk = Math.min(100, urls.filter((u) => { const h = urlHost(u.original); return h && isPunycode(h); }).length * 20 +
    urls.filter((u) => { const h = urlHost(u.original); return h && looksLikeTyposquat(h); }).length * 25 +
    attachments.filter((a) => ['application/x-msdownload','application/x-executable','application/vnd.microsoft.portable-executable','application/octet-stream'].includes(a.contentType.toLowerCase())).length * 20 +
    attachments.filter((a) => ['.exe','.bat','.cmd','.com','.ps1','.vbs','.js','.jar','.scr','.pif','.hta','.msi','.dll','.cpl'].some((e) => a.filename.toLowerCase().endsWith(e))).length * 25);
  return { cues, contentRisk, iocRisk, anchorMismatch: 0, urlCount: urls.length, attachmentCount: attachments.length };
}
function urlHost(url) { try { return new URL(url.replace(/^hxxp/i, 'http')).hostname.toLowerCase(); } catch (e) { const m = url.match(/:\/\/([^/\s?#]+)/); return m ? m[1].toLowerCase() : null; } }

const VERDICT_LIKELY_REAL = 'Likely Real';
const VERDICT_SUSPICIOUS = 'Suspicious / Unverified';
const VERDICT_LIKELY_FAKE = 'Likely Fake / Phishing';
const VERDICT_COMPROMISED = 'Compromised Sender';
function calibrateVerdict(stage1, stage2, parsed) {
  const { authRisk, authReasons, spf, dkim, dmarc, alignmentDkim, alignmentReturnPath, replyToMismatch, punycodeFrom, typosquatFrom, displayNameSpoof, fromDomain } = stage1;
  const { contentRisk, iocRisk, cues } = stage2;
  const contentIocRisk = Math.min(100, Math.round(contentRisk * 0.6 + iocRisk * 0.4));
  const combinedRisk = Math.min(100, Math.round(authRisk * 0.55 + contentIocRisk * 0.45));
  const coreAuthFails = spf === 'fail' || dkim === 'fail' || dmarc === 'fail';
  const senderLinkConflict = punycodeFrom || typosquatFrom || displayNameSpoof || replyToMismatch || alignmentDkim === false || alignmentReturnPath === false;
  let verdict, confidence = 'Medium', rationale = [];
  if (authReasons.length) rationale.push(`Auth: ${authReasons.join(', ')}`);
  if (cues.urgency.length) rationale.push(`Urgency cues: ${cues.urgency.join(', ')}`);
  if (cues.bec.length) rationale.push(`BEC cues: ${cues.bec.join(', ')}`);
  if (cues.credential.length) rationale.push(`Credential cues: ${cues.credential.join(', ')}`);
  if (cues.authority.length) rationale.push(`Authority cues: ${cues.authority.join(', ')}`);
  if (punycodeFrom) rationale.push('Punycode (xn--) From domain');
  if (typosquatFrom) rationale.push('Typosquat From domain');
  if (displayNameSpoof) rationale.push('Display-name spoof of known brand');
  if (replyToMismatch) rationale.push('Reply-To/From mismatch');
  if (coreAuthFails || senderLinkConflict) {
    if (combinedRisk >= 55 || (authRisk >= 40 && contentIocRisk >= 30)) { verdict = VERDICT_LIKELY_FAKE; confidence = combinedRisk >= 75 ? 'High' : 'Medium'; }
    else { verdict = VERDICT_SUSPICIOUS; confidence = 'Medium'; }
  } else if (spf === 'pass' && dkim === 'pass' && dmarc === 'pass' && alignmentDkim === true && alignmentReturnPath === true && combinedRisk < 25) {
    verdict = VERDICT_LIKELY_REAL; confidence = 'High';
  } else if (combinedRisk >= 65 || (authRisk >= 45 && contentIocRisk >= 40)) {
    verdict = VERDICT_LIKELY_FAKE; confidence = combinedRisk >= 85 ? 'High' : 'Medium';
  } else if (combinedRisk >= 35 || authRisk >= 30 || contentIocRisk >= 35) {
    verdict = VERDICT_SUSPICIOUS; confidence = 'Medium';
  } else if (spf === 'pass' || dkim === 'pass') {
    if (cues.bec.length >= 2 || (cues.urgency.length >= 2 && contentIocRisk >= 30)) { verdict = VERDICT_COMPROMISED; confidence = 'Medium'; }
    else { verdict = VERDICT_LIKELY_REAL; confidence = 'Medium'; }
  } else {
    verdict = VERDICT_SUSPICIOUS; confidence = 'Low';
  }
  const senderType = fromDomain && /gmail\.com$/i.test(fromDomain) ? 'gmail.com sender' : (fromDomain ? 'external domain' : 'unknown');
  return { verdict, confidence, combinedRisk, authRisk, contentIocRisk, rationale: rationale.length ? rationale : ['No strong signals detected'],
    signals: { spf, dkim, dmarc, alignmentDkim, alignmentReturnPath, replyToMismatch, punycodeFrom, typosquatFrom, displayNameSpoof,
      urgency: cues.urgency.length, authority: cues.authority.length, credential: cues.credential.length, bec: cues.bec.length,
      anchorMismatch: 0, urlCount: stage2.urlCount, attachmentCount: stage2.attachmentCount },
    senderType, coreAuthFails, senderLinkConflict };
}

async function maybeEnrich(raw, verdict) {
  const apiUrl = process.env.LLM_API_URL || process.env.VITE_LLM_API_URL;
  const apiKey = process.env.LLM_API_KEY;
  if (!apiKey || !apiUrl) return null;
  try {
    const fetch = (await import('node-fetch')).default;
    const resp = await fetch(apiUrl, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${apiKey}` },
      body: JSON.stringify({ model: 'gpt-3.5-turbo', messages: [
        { role: 'system', content: 'You are a forensic email analyst. Briefly enrich the verdict with 1-2 sentences.' },
        { role: 'user', content: `Verdict: ${verdict.verdict}. Rationale: ${verdict.rationale.join('; ')}. Headers: SPF=${verdict.signals.spf}, DKIM=${verdict.signals.dkim}, DMARC=${verdict.signals.dmarc}.` }
      ], max_tokens: 120 }),
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    return { note: data.choices?.[0]?.message?.content || 'LLM enrichment unavailable' };
  } catch (e) { return null; }
}
