/**
 * MailForensics AI — Analyzer & Verdict View
 * Drag-and-drop .eml upload, raw paste, sample fixtures, offline + backend analysis.
 */
import { useState, useCallback } from 'react';
import { Upload, Mail, Play, Loader2, AlertCircle, ShieldAlert, Activity, Layers, FileText } from 'lucide-react';
import { parseEml, sha256Async } from '../lib/parser';
import { computeStage1Signals, computeStage2Signals } from '../lib/forensics';
import { calibrateVerdict, verdictColor, verdictLabelClass } from '../lib/verdict';

const SAMPLES = [
  { id: 'verified-gmail', label: 'Verified Gmail receipt', file: 'verified-gmail.eml' },
  { id: 'forwarded-broken-spf', label: 'Forwarded legit — broken SPF / passing ARC', file: 'forwarded-broken-spf.eml' },
  { id: 'lookalike-phish', label: 'Lookalike-domain phishing', file: 'lookalike-phish.eml' },
  { id: 'displayname-replyto', label: 'Spoofed display name + Reply-To mismatch', file: 'displayname-replyto.eml' },
  { id: 'bec-wire', label: 'BEC wire-transfer lure', file: 'bec-wire.eml' },
  { id: 'compromised-gmail', label: 'Compromised real @gmail.com sender', file: 'compromised-gmail.eml' },
];

export default function Analyzer({ onComplete, isLoadingProp, setIsLoadingProp }) {
  const [rawInput, setRawInput] = useState('');
  const [selectedSample, setSelectedSample] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [backendError, setBackendError] = useState(null);
  const [useBackend, setUseBackend] = useState(false);
  const [result, setResult] = useState(null);
  const [isLocalLoading, setIsLocalLoading] = useState(false);

  const loadSample = useCallback(async (fileName) => {
    try {
      const res = await fetch(`/src/fixtures/${fileName}`);
      if (!res.ok) throw new Error('Fixture not found');
      const text = await res.text();
      setRawInput(text);
      setSelectedSample(fileName);
      setBackendError(null);
      setResult(null);
    } catch (e) {
      setBackendError(`Could not load sample fixture: ${e.message}`);
    }
  }, []);

  const handleDrop = useCallback((e) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.eml')) {
      setBackendError('Please upload a .eml file');
      return;
    }
    const reader = new FileReader();
    reader.onload = (ev) => {
      setRawInput(ev.target.result);
      setSelectedSample(null);
      setBackendError(null);
      setResult(null);
    };
    reader.readAsText(file);
  }, []);

  const runAnalysis = useCallback(async (raw) => {
    setIsLocalLoading(true);
    if (setIsLoadingProp) setIsLoadingProp(true);
    setBackendError(null);

    let analysisResult = null;
    if (useBackend) {
      try {
        const fnRes = await fetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ raw }),
        });
        if (!fnRes.ok) throw new Error('Backend unreachable');
        analysisResult = await fnRes.json();
        analysisResult.source = 'backend';
      } catch (e) {
        analysisResult = await analyzeOffline(raw);
        analysisResult.source = 'offline (backend fallback)';
      }
    } else {
      analysisResult = await analyzeOffline(raw);
      analysisResult.source = 'offline';
    }

    setResult(analysisResult);
    setIsLocalLoading(false);
    if (setIsLoadingProp) setIsLoadingProp(false);
    if (onComplete) onComplete(analysisResult);
  }, [useBackend, onComplete, setIsLoadingProp]);

  const analyzeOffline = async (raw) => {
    const parsed = parseEml(raw);
    const sha = await sha256Async(raw);
    const caseId = 'CASE-' + sha.slice(0, 8).toUpperCase();
    const ingestionTs = new Date().toISOString();

    const stage1 = computeStage1Signals(parsed, parsed.arcAuthResults);
    const stage2 = computeStage2Signals(parsed.textBody, parsed.htmlBody, parsed.urls, parsed.attachments);
    const verdict = calibrateVerdict(stage1, stage2, parsed);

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
    };
  };

  const riskBar = (value, label, colorClass) => (
    <div className="space-y-1" key={label}>
      <div className="flex justify-between text-[10px] uppercase tracking-wider text-soc-500">
        <span>{label}</span>
        <span className="font-mono text-xs">{value}/100</span>
      </div>
      <div className="w-full bg-soc-700 rounded-full h-2">
        <div className={`bg-${colorClass} h-2 rounded-full`} style={{ width: `${Math.min(100, value)}%` }}></div>
      </div>
    </div>
  );

  return (
    <div className="space-y-6">
      {/* Ingest area */}
      <div className="card">
        <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
          <div>
            <h2 className="text-xl font-bold text-white mb-1">Ingest Email</h2>
            <p className="text-sm text-soc-400">Drop a .eml file, paste RFC-822 source, or load a built-in sample.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            {SAMPLES.map((s) => (
              <button
                key={s.id}
                onClick={() => loadSample(s.file)}
                className={`text-xs px-3 py-1.5 rounded border ${
                  selectedSample === s.file
                    ? 'bg-amber-500/20 border-amber-500 text-amber-300'
                    : 'border-soc-700 text-soc-400 hover:border-soc-500 hover:text-soc-200'
                }`}
              >
                <Mail size={12} className="mr-1" /> {s.label}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-4">
          <div
            onDragEnter={(e) => { e.preventDefault(); setDragActive(true); }}
            onDragLeave={(e) => { e.preventDefault(); setDragActive(false); }}
            onDrop={handleDrop}
            className={`border-2 border-dashed rounded-xl p-6 transition-all relative ${
              dragActive
                ? 'bg-amber-500/10 border-amber-500'
                : 'border-soc-700 hover:border-soc-500 bg-soc-800/30'
            }`}
          >
            {dragActive && (
              <div className="absolute inset-0 bg-black/40 flex items-center justify-center">
                <div className="text-center">
                  <div className="text-amber-400 text-4xl mb-2">⬇</div>
                  <p className="text-amber-200 text-sm font-medium">Drop .eml file here</p>
                </div>
              </div>
            )}
            <textarea
              className="w-full h-64 bg-transparent border-0 text-sm font-mono text-soc-300 focus:ring-0 resize-none placeholder-soc-600/60"
              placeholder="Paste full RFC-822 / .eml source here…"
              value={rawInput}
              onChange={(e) => setRawInput(e.target.value)}
              spellCheck={false}
            />
          </div>
          <div className="mt-4 flex flex-col sm:flex-row gap-3">
            <button
              onClick={() => rawInput.trim() && runAnalysis(rawInput)}
              disabled={!rawInput.trim() || isLocalLoading || isLoadingProp}
              className="btn-primary w-full sm:w-auto disabled:opacity-50"
            >
              {isLocalLoading || isLoadingProp ? <Loader2 size={18} className="animate-spin mr-2" /> : <Play size={18} />} Analyze Message
            </button>
            <label className="flex items-center gap-2 text-xs text-soc-400 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={useBackend}
                onChange={(e) => setUseBackend(e.target.checked)}
                className="rounded bg-soc-700 border-soc-600 text-amber-500 focus:ring-amber-500"
              />
              Use Netlify backend (optional)
            </label>
            {useBackend && <span className="text-[10px] text-soc-500">offline fallback if unreachable</span>}
          </div>
          {backendError && (
            <div className="mt-3 p-3 rounded bg-danger-600/10 border border-danger-600/30 text-danger-300 text-sm">
              <AlertCircle size={16} className="mr-2" /> {backendError}
            </div>
          )}
        </div>
      </div>

      {/* Verdict panel */}
      <div className="card space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider">Verdict & Signals</h3>
          {result && (
            <span className={verdictLabelClass(result.verdict)}>{result.verdict}</span>
          )}
        </div>

        {!result ? (
          <div className="text-center py-10 border border-soc-700 rounded-lg bg-soc-800/50">
            <ShieldAlert size={40} className="mx-auto mb-3 text-soc-700" />
            <p className="text-xs text-soc-500 uppercase tracking-wider mb-2">No case loaded</p>
            <p className="text-xs text-soc-600">Ingest and analyze a message to see the verdict.</p>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {riskBar(result.authRisk, 'Auth Risk', 'danger-600')}
              {riskBar(result.contentIocRisk, 'Content / IOC Risk', 'amber-600')}
              {riskBar(result.combinedRisk, 'Combined Risk', result.verdict.includes('Fake') || result.verdict.includes('Compromised') ? 'danger-600' : 'success-600')}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="p-3 rounded bg-soc-800/50 border border-soc-700">
                <p className="text-[10px] uppercase tracking-wider text-soc-500 mb-1">Case ID</p>
                <p className="text-xs font-mono text-soc-200">{result.caseId}</p>
              </div>
              <div className="p-3 rounded bg-soc-800/50 border border-soc-700">
                <p className="text-[10px] uppercase tracking-wider text-soc-500 mb-1">Ingested (UTC)</p>
                <p className="text-xs font-mono text-soc-200">{result.ingestionTs}</p>
              </div>
              <div className="p-3 rounded bg-soc-800/50 border border-soc-700">
                <p className="text-[10px] uppercase tracking-wider text-soc-500 mb-1">SHA-256</p>
                <p className="text-xs font-mono text-soc-200 truncate">{result.sha256}</p>
              </div>
              <div className="p-3 rounded bg-soc-800/50 border border-soc-700">
                <p className="text-[10px] uppercase tracking-wider text-soc-500 mb-1">Confidence</p>
                <p className="text-xs font-mono text-soc-200">{result.confidence}</p>
              </div>
              <div className="p-3 rounded bg-soc-800/50 border border-soc-700">
                <p className="text-[10px] uppercase tracking-wider text-soc-500 mb-1">Source</p>
                <p className="text-xs font-mono text-soc-200">{result.source}</p>
              </div>
              <div className="p-3 rounded bg-soc-800/50 border border-soc-700">
                <p className="text-[10px] uppercase tracking-wider text-soc-500 mb-1">Sender type</p>
                <p className="text-xs font-mono text-soc-200">{result.senderType}</p>
              </div>
            </div>

            <div className="p-3 rounded bg-soc-800/50 border border-soc-700">
              <p className="text-[10px] uppercase tracking-wider text-soc-500 mb-2">Detection rationale</p>
              <ul className="text-sm text-soc-200 space-y-1 list-disc pl-5">
                {result.rationale.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>

            <div className="p-3 rounded bg-soc-800/50 border border-soc-700">
              <p className="text-[10px] uppercase tracking-wider text-soc-500 mb-2">Limitations</p>
              <p className="text-xs text-soc-400 leading-relaxed">
                Offline heuristic scoring. Auth results are read from headers (can be forged if path is compromised). Novel IDN homoglyphs may be missed. No external LLM enrichment unless configured.
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
