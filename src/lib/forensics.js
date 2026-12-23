/**
 * MailForensics AI — Stage 1 & Stage 2 Detection Engine
 * Deterministic, offline-first forensic scoring.
 */

import { extractDomain, extractDisplayName } from './parser';

const TYPO_SQUAT_TARGETS = ['gmail.com', 'google.com', 'yahoo.com', 'outlook.com', 'microsoft.com', 'paypal.com', 'apple.com', 'facebook.com', 'netflix.com', 'amazon.com', 'bankofamerica.com', 'chase.com'];

const BEC_CUES = ['wire transfer', 'urgent payment', 'invoice', 'payment due', 'account update', 'vendor change', 'new bank account', 'routing number', 'ACH', 'immediately', 'confidential', 'discreet'];

const URGENCY_CUES = ['urgent', 'immediate', 'act now', 'within 24 hours', 'expires', 'suspended', 'locked', 'verify now', 'action required', 'final notice'];

const AUTHORITY_CUES = ['it department', 'security team', 'administrator', 'help desk', 'microsoft support', 'google team', 'account security', 'compliance', 'audit'];

const CREDENTIAL_CUES = ['password', 'sign in', 'login', 'credentials', 'verify your account', 'account verification', 'two-factor', '2fa', 'authentication', 'reset your password'];

const SUSPICIOUS_MIME = ['application/x-msdownload', 'application/x-executable', 'application/vnd.microsoft.portable-executable', 'application/octet-stream', 'application/x-msdos-program'];
const DANGEROUS_EXT = ['.exe', '.bat', '.cmd', '.com', '.ps1', '.vbs', '.js', '.jar', '.scr', '.pif', '.hta', '.msi', '.dll', '.cmd', '.cpl'];

export function parseAuthResults(authResults) {
  const out = { spf: null, dkim: null, dmarc: null };
  if (!authResults) return out;
  const lower = authResults.toLowerCase();

  const spfMatch = lower.match(/spf=([a-z0-9-]+)/i);
  if (spfMatch) out.spf = spfMatch[1];

  const dkimMatch = lower.match(/dkim=([a-z0-9-]+)/i);
  if (dkimMatch) out.dkim = dkimMatch[1];

  const dmarcMatch = lower.match(/dmarc=([a-z0-9-]+)/i);
  if (dmarcMatch) out.dmarc = dmarcMatch[1];

  return out;
}

export function parseArcResults(arcAuthResults) {
  const out = { spf: null, dkim: null, dmarc: null };
  if (!arcAuthResults) return out;
  const lower = arcAuthResults.toLowerCase();
  const spfMatch = lower.match(/spf=([a-z0-9-]+)/i);
  if (spfMatch) out.spf = spfMatch[1];
  const dkimMatch = lower.match(/dkim=([a-z0-9-]+)/i);
  if (dkimMatch) out.dkim = dkimMatch[1];
  const dmarcMatch = lower.match(/dmarc=([a-z0-9-]+)/i);
  if (dmarcMatch) out.dmarc = dmarcMatch[1];
  return out;
}

export function isPunycode(domain) {
  return !!domain && /^xn--/.test(domain.toLowerCase());
}

export function looksLikeTyposquat(domain) {
  if (!domain) return false;
  const d = domain.toLowerCase();
  for (const target of TYPO_SQUAT_TARGETS) {
    const distance = levenshtein(d, target);
    if (distance <= 2 && d !== target && d.includes(target.slice(0, 4))) return true;
    // homoglyph-ish: added/removed chars
    if (d.replace(/[^a-z0-9.-]/g, '') === target.replace(/[^a-z0-9.-]/g, '') && d !== target) return true;
  }
  return false;
}

function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, (_, i) => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      if (a[i - 1] === b[j - 1]) dp[i][j] = dp[i - 1][j - 1];
      else dp[i][j] = 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

export function parseReceivedHops(receivedList) {
  const hops = [];
  if (!receivedList || receivedList.length === 0) return hops;

  // Reverse so index 0 is the first hop (closest to sender)
  const ordered = [...receivedList].reverse();
  let prevTs = null;

  for (let i = 0; i < ordered.length; i++) {
    const raw = ordered[i];
    const hop = { index: i + 1, raw, relay: null, ip: null, domain: null, protocol: null, timestamp: null, delta: null, anomaly: false };

    // Relay host: "from X ([IP])"
    const fromMatch = raw.match(/from\s+([^\s;(]+)(?:\s*\(([^)]*)\))?/i);
    if (fromMatch) {
      hop.relay = fromMatch[1];
      const inner = fromMatch[2] || '';
      const ipMatch = inner.match(/\(?([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)\)?/) || raw.match(/\[([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)\]/);
      if (ipMatch) hop.ip = ipMatch[1] || ipMatch[0];
      const domMatch = hop.relay && hop.relay.match(/@?([a-z0-9.-]+)/i);
      if (domMatch) hop.domain = domMatch[1];
    }

    // Protocol: "with ESMTPS" / "with SMTP"
    const protoMatch = raw.match(/\bwith\s+([A-Za-z0-9.-]+)/i);
    if (protoMatch) hop.protocol = protoMatch[1];

    // Timestamp: last date-like token
    const tsMatch = raw.match(/;\s*(.+)$/);
    if (tsMatch) {
      hop.timestamp = tsMatch[1].trim();
      const d = new Date(hop.timestamp);
      if (!isNaN(d.getTime())) {
        if (prevTs) hop.delta = Math.round((d.getTime() - prevTs.getTime()) / 1000);
        prevTs = d;
        if (hop.delta !== undefined && (hop.delta < 0 || hop.delta > 86400)) hop.anomaly = true;
      }
    }

    hops.push(hop);
  }
  return hops;
}

export function defangUrl(url) {
  if (!url) return url;
  return url
    .replace(/^https?:\/\//i, 'hxxp://')
    .replace(/^hxxps?:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]');
}

export function urlHost(url) {
  try {
    return new URL(url.replace(/^hxxp/i, 'http')).hostname.toLowerCase();
  } catch (e) {
    const m = url.match(/:\/\/([^/\s?#]+)/);
    return m ? m[1].toLowerCase() : null;
  }
}

export function analyzeContent(textBody, htmlBody, urls, attachments) {
  const text = (textBody || '') + ' ' + (htmlBody || '');
  const lower = text.toLowerCase();

  const cues = {
    urgency: URGENCY_CUES.filter((c) => lower.includes(c)),
    authority: AUTHORITY_CUES.filter((c) => lower.includes(c)),
    credential: CREDENTIAL_CUES.filter((c) => lower.includes(c)),
    bec: BEC_CUES.filter((c) => lower.includes(c)),
  };

  const contentRisk = Math.min(100,
    cues.urgency.length * 12 +
    cues.authority.length * 10 +
    cues.credential.length * 15 +
    cues.bec.length * 18
  );

  const iocRisk = Math.min(100,
    urls.filter((u) => urlHost(u.original) && isPunycode(urlHost(u.original))).length * 20 +
    urls.filter((u) => urlHost(u.original) && looksLikeTyposquat(urlHost(u.original))).length * 25 +
    attachments.filter((a) => SUSPICIOUS_MIME.includes(a.contentType.toLowerCase())).length * 20 +
    attachments.filter((a) => DANGEROUS_EXT.some((e) => a.filename.toLowerCase().endsWith(e))).length * 25
  );

  const anchorMismatch = urls.filter((u) => {
    // crude check: visible text looks like URL but href differs
    return u.visibleText && u.href && normalizeHost(u.visibleText) !== normalizeHost(u.href);
  }).length;

  return { cues, contentRisk, iocRisk, anchorMismatch, urlCount: urls.length, attachmentCount: attachments.length };
}

function normalizeHost(s) {
  try { return new URL(s.replace(/^hxxp/i, 'http')).hostname.toLowerCase(); } catch (e) { return null; }
}

export function computeStage1Signals(parsed, arc) {
  const fromDomain = extractDomain(parsed.from);
  const dkimDomain = extractDomain(parsed.messageId) || null; // fallback, DKIM d= parsed separately
  const returnPathDomain = extractDomain(parsed.returnPath);
  const displayName = extractDisplayName(parsed.from);

  const auth = parseAuthResults(parsed.authResults);
  const arcAuth = parseArcResults(parsed.arcAuthResults || arc);

  const spf = auth.spf || arcAuth.spf;
  const dkim = auth.dkim || arcAuth.dkim;
  const dmarc = auth.dmarc || arcAuth.dmarc;

  const dkimD = extractDkimD(parsed.authResults) || extractDkimD(parsed.arcAuthResults || arc);
  const alignmentDkim = dkimD && fromDomain ? dkimD.toLowerCase() === fromDomain.toLowerCase() : null;
  const alignmentReturnPath = returnPathDomain && fromDomain ? returnPathDomain.toLowerCase() === fromDomain.toLowerCase() : null;

  const replyToMismatch = parsed.replyTo && fromDomain && extractDomain(parsed.replyTo) && extractDomain(parsed.replyTo).toLowerCase() !== fromDomain.toLowerCase();
  const missingMessageId = !parsed.messageId || parsed.messageId.trim() === '';
  const malformedMessageId = parsed.messageId && !/<[^@]+@[^>]+>/.test(parsed.messageId);
  const punycodeFrom = fromDomain ? isPunycode(fromDomain) : false;
  const typosquatFrom = fromDomain ? looksLikeTyposquat(fromDomain) : false;
  const displayNameSpoof = displayName && fromDomain ? displayNameSpoofsBrand(displayName, fromDomain) : false;

  let authRisk = 0;
  const reasons = [];

  if (spf === 'fail' || spf === 'softfail') { authRisk += 30; reasons.push(`SPF ${spf}`); }
  else if (spf === 'neutral' || spf === 'none') { authRisk += 15; reasons.push(`SPF ${spf}`); }
  else if (spf === 'pass') { authRisk += 0; }

  if (dkim === 'fail') { authRisk += 25; reasons.push(`DKIM fail`); }
  else if (dkim === 'neutral' || dkim === 'none') { authRisk += 10; reasons.push(`DKIM ${dkim}`); }

  if (dmarc === 'fail') { authRisk += 25; reasons.push(`DMARC fail`); }
  else if (dmarc === 'neutral' || dmarc === 'none') { authRisk += 10; reasons.push(`DMARC ${dmarc}`); }

  if (alignmentDkim === false) { authRisk += 15; reasons.push('DKIM/domain misalignment'); }
  if (alignmentReturnPath === false) { authRisk += 10; reasons.push('Return-Path/domain misalignment'); }
  if (replyToMismatch) { authRisk += 15; reasons.push('Reply-To mismatch'); }
  if (missingMessageId) { authRisk += 10; reasons.push('Missing Message-ID'); }
  if (malformedMessageId) { authRisk += 10; reasons.push('Malformed Message-ID'); }
  if (punycodeFrom) { authRisk += 20; reasons.push('Punycode/IDN From domain'); }
  if (typosquatFrom) { authRisk += 25; reasons.push('Typosquat From domain'); }
  if (displayNameSpoof) { authRisk += 15; reasons.push('Display-name spoof'); }

  return {
    authRisk: Math.min(100, authRisk),
    authReasons: reasons,
    spf, dkim, dmarc,
    arcSpf: arcAuth.spf, arcDkim: arcAuth.dkim, arcDmarc: arcAuth.dmarc,
    fromDomain, dkimDomain, returnPathDomain, displayName,
    alignmentDkim, alignmentReturnPath,
    replyToMismatch, missingMessageId, malformedMessageId, punycodeFrom, typosquatFrom, displayNameSpoof,
  };
}

function extractDkimD(header) {
  if (!header) return null;
  const m = header.match(/dkim=([a-z0-9.-]+)/i) || header.match(/d=([a-z0-9.-]+)/i);
  return m ? m[1] : null;
}

function displayNameSpoofsBrand(displayName, domain) {
  const brands = ['paypal', 'microsoft', 'google', 'apple', 'amazon', 'netflix', 'facebook', 'bank of america', 'chase', 'yahoo', 'outlook', 'dhl', 'fedex'];
  const dn = displayName.toLowerCase();
  const dom = domain.toLowerCase();
  for (const b of brands) {
    if (dn.includes(b) && !dom.includes(b)) return true;
  }
  return false;
}

export function computeStage2Signals(textBody, htmlBody, urls, attachments) {
  return analyzeContent(textBody, htmlBody, urls, attachments);
}
