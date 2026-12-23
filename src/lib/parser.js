/**
 * MailForensics AI — Offline EML / RFC-822 Parser
 * Pure frontend parser so sample .eml fixtures work without any backend.
 */

export function parseEml(raw) {
  if (typeof raw !== 'string') throw new Error('Input must be a string');

  const normalized = raw.replace(/\r\n/g, '\n').replace(/\r/g, '\n');

  // Split headers from body at first blank line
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
  Object.entries(headers).forEach(([k, v]) => {
    lowerHeaders[k.toLowerCase()] = v;
  });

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

  // Body parts
  const contentType = headers['Content-Type'] || headers['content-type'] || '';
  const contentTransferEncoding = headers['Content-Transfer-Encoding'] || headers['content-transfer-encoding'] || '';

  const textBody = extractTextBody(body, contentType, contentTransferEncoding);
  const htmlBody = extractHtmlBody(body, contentType, contentTransferEncoding);

  const urls = extractUrls(textBody + '\n' + htmlBody);
  const attachments = extractAttachments(body, contentType);

  return {
    raw,
    headers,
    lowerHeaders,
    from,
    to,
    replyTo,
    returnPath,
    messageId,
    date,
    subject,
    authResults,
    arcAuthResults,
    receivedList,
    contentType,
    contentTransferEncoding,
    body,
    textBody,
    htmlBody,
    urls,
    attachments,
  };
}

function parseHeaders(headerBlock) {
  const headers = {};
  const lines = headerBlock.split('\n');
  let currentKey = null;
  let currentVal = [];

  const flush = () => {
    if (currentKey) {
      const key = currentKey.trim();
      const val = currentVal.join(' ').trim();
      if (headers[key] === undefined) {
        headers[key] = val;
      } else if (Array.isArray(headers[key])) {
        headers[key].push(val);
      } else {
        headers[key] = [headers[key], val];
      }
    }
    currentKey = null;
    currentVal = [];
  };

  for (const line of lines) {
    if (/^[\t ]/.test(line)) {
      // Folded continuation
      if (currentKey) currentVal.push(line.trim());
    } else if (line.trim() === '') {
      flush();
    } else {
      flush();
      const colonIdx = line.indexOf(':');
      if (colonIdx === -1) continue;
      currentKey = line.slice(0, colonIdx);
      currentVal = [line.slice(colonIdx + 1)];
    }
  }
  flush();
  return headers;
}

function extractTextBody(body, contentType, cte) {
  if (!body) return '';
  const isMultipart = /multipart/i.test(contentType);
  if (isMultipart) {
    // crude: return everything after first part boundary as text fallback
    return stripHtmlTags(body);
  }
  const decoded = decodeCte(body, cte);
  if (/text\/html/i.test(contentType)) return stripHtmlTags(decoded);
  return decoded;
}

function extractHtmlBody(body, contentType, cte) {
  if (!body) return '';
  const isMultipart = /multipart/i.test(contentType);
  if (!isMultipart && /text\/html/i.test(contentType)) {
    return decodeCte(body, cte);
  }
  // Extract HTML-ish content from multipart
  const htmlMatch = body.match(/<html[\s\S]*<\/html>|<body[\s\S]*<\/body>/i);
  return htmlMatch ? htmlMatch[0] : '';
}

function stripHtmlTags(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function decodeCte(text, cte) {
  if (!cte) return text;
  const lower = cte.toLowerCase().trim();
  if (lower === 'base64') {
    try {
      return atob(text.replace(/\s/g, ''));
    } catch (e) {
      return text;
    }
  }
  if (lower === 'quoted-printable' || lower === 'quotedprintable') {
    return quotedPrintableDecode(text);
  }
  return text;
}

function quotedPrintableDecode(text) {
  return text
    .replace(/=\r?\n/g, '')
    .replace(/=([0-9A-Fa-f]{2})/g, (m, hex) => {
      try { return decodeURIComponent('%' + hex); } catch (e) { return m; }
    });
}

function extractUrls(text) {
  if (!text) return [];
  const urlRegex = /(?:https?:\/\/|hxxp:\/\/|hxxps:\/\/)[^\s<>"'()]+/gi;
  const matches = [...text.matchAll(urlRegex)];
  const seen = new Set();
  const urls = [];
  for (const m of matches) {
    let u = m[0];
    // Normalize hxxp back to http for analysis but keep original for display
    const normalized = u.replace(/^hxxps?/i, (s) => s.replace('xx', 't'));
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    urls.push({ original: u, normalized, href: normalized });
  }
  return urls;
}

function extractAttachments(body, contentType) {
  const attachments = [];
  if (!body) return attachments;
  const boundaryMatch = contentType.match(/boundary="?([^";\s]+)"?/);
  if (!boundaryMatch) return attachments;
  const boundary = boundaryMatch[1];
  const parts = body.split(`--${boundary}`);
  for (const part of parts) {
    if (part.trim() === '' || part.trim() === '--') continue;
    const fnameMatch = part.match(/filename="?([^";\n]+)"?/i);
    const ctypeMatch = part.match(/Content-Type:\s*([^\n;]+)/i);
    const cteMatch = part.match(/Content-Transfer-Encoding:\s*([^\n]+)/i);
    if (fnameMatch) {
      attachments.push({
        filename: fnameMatch[1].trim(),
        contentType: ctypeMatch ? ctypeMatch[1].trim() : 'application/octet-stream',
        transferEncoding: cteMatch ? cteMatch[1].trim() : '7bit',
        size: part.length,
      });
    }
  }
  return attachments;
}

export function extractDomain(emailOrHeader) {
  if (!emailOrHeader) return null;
  const m = emailOrHeader.match(/<([^>]+)>/) || emailOrHeader.match(/([^\s<@]+@[^\s<@>]+)/);
  const addr = m ? m[1] : emailOrHeader.trim();
  const at = addr.lastIndexOf('@');
  if (at === -1) return null;
  return addr.slice(at + 1).toLowerCase();
}

export function extractDisplayName(fromHeader) {
  if (!fromHeader) return '';
  const m = fromHeader.match(/^([^<]+)</);
  return m ? m[1].trim().replace(/"/g, '') : '';
}

export function sha256Async(str) {
  const msgBuf = new TextEncoder().encode(str);
  return crypto.subtle.digest('SHA-256', msgBuf).then((buf) => {
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  });
}
