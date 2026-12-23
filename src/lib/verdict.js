/**
 * MailForensics AI — Verdict Calibration
 * Deterministic fusion of Stage 1 (Auth) + Stage 2 (Content/IOC) risk.
 */

export const VERDICT_LIKELY_REAL = 'Likely Real';
export const VERDICT_SUSPICIOUS = 'Suspicious / Unverified';
export const VERDICT_LIKELY_FAKE = 'Likely Fake / Phishing';
export const VERDICT_COMPROMISED = 'Compromised Sender';

export function calibrateVerdict(stage1, stage2, parsed) {
  const { authRisk, authReasons, spf, dkim, dmarc, alignmentDkim, alignmentReturnPath, replyToMismatch, punycodeFrom, typosquatFrom, displayNameSpoof, fromDomain } = stage1;
  const { contentRisk, iocRisk, cues, anchorMismatch, urlCount, attachmentCount } = stage2;

  const contentIocRisk = Math.min(100, Math.round(contentRisk * 0.6 + iocRisk * 0.4));
  const combinedRisk = Math.min(100, Math.round(authRisk * 0.55 + contentIocRisk * 0.45));

  const coreAuthFails = spf === 'fail' || dkim === 'fail' || dmarc === 'fail';
  const senderLinkConflict = punycodeFrom || typosquatFrom || displayNameSpoof || replyToMismatch || alignmentDkim === false || alignmentReturnPath === false;

  let verdict;
  let confidence = 'Medium';
  let rationale = [];

  // Build rationale
  if (authReasons.length) rationale.push(`Auth: ${authReasons.join(', ')}`);
  if (cues.urgency.length) rationale.push(`Urgency cues: ${cues.urgency.join(', ')}`);
  if (cues.bec.length) rationale.push(`BEC cues: ${cues.bec.join(', ')}`);
  if (cues.credential.length) rationale.push(`Credential cues: ${cues.credential.join(', ')}`);
  if (cues.authority.length) rationale.push(`Authority cues: ${cues.authority.join(', ')}`);
  if (anchorMismatch) rationale.push(`${anchorMismatch} visible-link/href mismatch(es)`);
  if (punycodeFrom) rationale.push('Punycode (xn--) From domain');
  if (typosquatFrom) rationale.push('Typosquat From domain');
  if (displayNameSpoof) rationale.push('Display-name spoof of known brand');
  if (replyToMismatch) rationale.push('Reply-To/From mismatch');

  // --- Verdict rules ---
  // Never "Likely Real" if core auth fails or sender/link domains conflict.
  if (coreAuthFails || senderLinkConflict) {
    if (combinedRisk >= 55 || (authRisk >= 40 && contentIocRisk >= 30)) {
      verdict = VERDICT_LIKELY_FAKE;
      confidence = combinedRisk >= 75 ? 'High' : 'Medium';
    } else {
      verdict = VERDICT_SUSPICIOUS;
      confidence = 'Medium';
    }
  } else if (spf === 'pass' && dkim === 'pass' && dmarc === 'pass' && alignmentDkim === true && alignmentReturnPath === true && combinedRisk < 25) {
    verdict = VERDICT_LIKELY_REAL;
    confidence = 'High';
  } else if (combinedRisk >= 65 || (authRisk >= 45 && contentIocRisk >= 40)) {
    verdict = VERDICT_LIKELY_FAKE;
    confidence = combinedRisk >= 85 ? 'High' : 'Medium';
  } else if (combinedRisk >= 35 || authRisk >= 30 || contentIocRisk >= 35) {
    verdict = VERDICT_SUSPICIOUS;
    confidence = 'Medium';
  } else if (spf === 'pass' || dkim === 'pass') {
    // Compromised real sender: auth passes but strong social engineering cues
    if (cues.bec.length >= 2 || (cues.urgency.length >= 2 && contentIocRisk >= 30)) {
      verdict = VERDICT_COMPROMISED;
      confidence = 'Medium';
    } else {
      verdict = VERDICT_LIKELY_REAL;
      confidence = 'Medium';
    }
  } else {
    verdict = VERDICT_SUSPICIOUS;
    confidence = 'Low';
  }

  // Determine sender type label
  const senderType = fromDomain && /gmail\.com$/i.test(fromDomain) ? 'gmail.com sender' : (fromDomain ? 'external domain' : 'unknown');

  return {
    verdict,
    confidence,
    combinedRisk,
    authRisk,
    contentIocRisk,
    rationale: rationale.length ? rationale : ['No strong signals detected'],
    signals: {
      spf, dkim, dmarc,
      alignmentDkim, alignmentReturnPath,
      replyToMismatch, punycodeFrom, typosquatFrom, displayNameSpoof,
      urgency: cues.urgency.length, authority: cues.authority.length,
      credential: cues.credential.length, bec: cues.bec.length,
      anchorMismatch, urlCount, attachmentCount,
    },
    senderType,
    coreAuthFails,
    senderLinkConflict,
  };
}

export function verdictColor(verdict) {
  switch (verdict) {
    case VERDICT_LIKELY_REAL: return 'success-600';
    case VERDICT_SUSPICIOUS: return 'amber-500';
    case VERDICT_COMPROMISED: return 'amber-600';
    case VERDICT_LIKELY_FAKE: return 'danger-600';
    default: return 'soc-500';
  }
}

export function verdictLabelClass(verdict) {
  const c = verdictColor(verdict);
  const map = {
    'success-600': 'bg-success-600/10 border-success-600/30 text-success-400',
    'amber-500': 'bg-amber-500/10 border-amber-500/30 text-amber-400',
    'amber-600': 'bg-amber-600/10 border-amber-600/30 text-amber-400',
    'danger-600': 'bg-danger-600/10 border-danger-600/30 text-danger-400',
    'soc-500': 'bg-soc-600/10 border-soc-600/30 text-soc-400',
  };
  return `badge ${map[c] || map['soc-500']}`;
}
