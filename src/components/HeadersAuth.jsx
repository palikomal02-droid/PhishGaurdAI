/**
 * MailForensics AI — Headers & Auth View
 */
import { Layers, Check, AlertTriangle, ShieldAlert, Mail, ArrowRight, Copy } from 'lucide-react';

export default function HeadersAuth({ caseData }) {
  if (!caseData) {
    return (
      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Headers & Auth</h3>
        <div className="text-center py-10 text-soc-500 text-sm">Analyze a message to view header forensics.</div>
      </div>
    );
  }

  const { spf, dkim, dmarc, arcSpf, arcDkim, arcDmarc, from, to, replyTo, returnPath, messageId, date, subject, displayName, fromDomain, dkimDomain, returnPathDomain, alignmentDkim, alignmentReturnPath, replyToMismatch, punycodeFrom, typosquatFrom, displayNameSpoof, missingMessageId, malformedMessageId, headers } = caseData;

  const statusIcon = (pass) => (pass ? <Check size={14} className="text-success-500" /> : <AlertTriangle size={14} className="text-danger-500" />);

  return (
    <div className="space-y-5">
      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">RFC-822 Headers</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
          {headerRow("From", `${displayName ? `"${displayName}" ` : ''}<${from || '—'}>`)}
          {headerRow("To", to || '—')}
          {headerRow("Reply-To", replyTo || '—', replyToMismatch)}
          {headerRow("Return-Path", returnPath || '—')}
          {headerRow("Subject", subject || '—')}
          {headerRow("Date", date || '—')}
          {headerRow("Message-ID", messageId || '—', missingMessageId || malformedMessageId)}
          {headerRow("From domain", fromDomain || '—', punycodeFrom || typosquatFrom)}
        </div>
      </div>

      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Authentication & Alignment</h3>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-4">
          {authCard("SPF", spf || 'none', arcSpf)}
          {authCard("DKIM", dkim || 'none', arcDkim)}
          {authCard("DMARC", dmarc || 'none', arcDmarc)}
        </div>
        <div className="space-y-3">
          {alignRow("DKIM domain alignment", alignmentDkim, `d=${dkimDomain || '—'} vs From=${fromDomain || '—'}`)}
          {alignRow("Return-Path alignment", alignmentReturnPath, `${returnPathDomain || '—'} vs From=${fromDomain || '—'}`)}
          {alignRow("Reply-To / From match", !replyToMismatch, !replyToMismatch ? 'Match' : 'Mismatch', !replyToMismatch)}
          {alignRow("Punycode / IDN From", !punycodeFrom, punycodeFrom ? 'Yes (xn--)' : 'No', !punycodeFrom)}
          {alignRow("Typosquat From domain", !typosquatFrom, typosquatFrom ? 'Possible' : 'No', !typosquatFrom)}
          {alignRow("Display-name spoof", !displayNameSpoof, displayNameSpoof ? 'Suspected' : 'No', !displayNameSpoof)}
          {alignRow("Message-ID present & valid", !(missingMessageId || malformedMessageId), (missingMessageId ? 'Missing' : malformedMessageId ? 'Malformed' : 'Valid'), !(missingMessageId || malformedMessageId))}
        </div>
        <p className="text-[10px] text-soc-500 mt-3">ARC = Authenticated Received Chain. Values read from headers; can be forged if the mail path is compromised.</p>
      </div>

      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Raw Headers (JSON)</h3>
        <div className="bg-soc-900 border border-soc-800 rounded-lg p-3 overflow-x-auto">
          <pre className="font-mono text-xs text-soc-400">{JSON.stringify(headers || {}, null, 2)}</pre>
        </div>
        <button className="btn-outline text-xs mt-2" onClick={() => navigator.clipboard.writeText(JSON.stringify(headers || {}, null, 2))}>
          <Copy size={14} className="mr-1" /> Copy JSON
        </button>
      </div>
    </div>
  );
}

function headerRow(label, value, bad = false) {
  return (
    <div className="p-2 rounded bg-soc-900/50 border border-soc-800 flex flex-col">
      <span className="text-[10px] uppercase tracking-wider text-soc-500">{label}</span>
      <span className={`text-sm font-mono ${bad ? 'text-danger-400' : 'text-soc-200'}`} title={value}>{value}</span>
    </div>
  );
}

function authCard(name, value, arcValue) {
  const pass = value === 'pass';
  return (
    <div className="p-3 rounded bg-soc-900/50 border border-soc-800">
      <div className="flex items-center justify-between mb-1">
        <span className="text-xs font-bold uppercase tracking-wider text-soc-300">{name}</span>
        {arcValue !== undefined && <span className="text-[10px] text-soc-600">ARC</span>}
      </div>
      <div className="flex items-center gap-2">
        {statusIcon(pass)}
        <span className={`text-xs font-mono ${pass ? 'text-success-400' : 'text-soc-400'}`}>{value}</span>
        {arcValue !== undefined && (
          <span className="ml-2 text-xs font-mono text-soc-500">{arcValue}</span>
        )}
      </div>
    </div>
  );
}

function alignRow(label, ok, detail, pass = ok) {
  return (
    <div className="flex items-center justify-between p-2 rounded bg-soc-900/50 border border-soc-800">
      <div>
        <span className="text-xs font-medium text-soc-300">{label}</span>
        <span className="text-[10px] text-soc-500 block">{detail}</span>
      </div>
      <span className={`text-xs font-mono ${pass ? 'text-success-400' : 'text-danger-400'}`}>
        {pass ? 'PASS' : 'FAIL'}
      </span>
    </div>
  );
}
