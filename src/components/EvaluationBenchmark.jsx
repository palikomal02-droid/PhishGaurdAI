/**
 * MailForensics AI — Evaluation Benchmark View
 * Runs all 6 fixtures through the offline pipeline and computes confusion-matrix
 * style metrics vs. expected ground-truth labels.
 */
import { useState, useCallback } from 'react';
import { BarChart3, AlertTriangle, CheckCircle, Loader2, Play } from 'lucide-react';
import { parseEml, sha256Async } from '../lib/parser';
import { computeStage1Signals, computeStage2Signals } from '../lib/forensics';
import { calibrateVerdict } from '../lib/verdict';

const FIXTURES = [
  { file: 'verified-gmail.eml', expected: 'Likely Real', label: 'Verified Gmail receipt' },
  { file: 'forwarded-broken-spf.eml', expected: 'Suspicious / Unverified', label: 'Forwarded legit (broken SPF / ARC pass)' },
  { file: 'lookalike-phish.eml', expected: 'Likely Fake / Phishing', label: 'Lookalike-domain phishing' },
  { file: 'displayname-replyto.eml', expected: 'Likely Fake / Phishing', label: 'Display-name spoof + Reply-To mismatch' },
  { file: 'bec-wire.eml', expected: 'Compromised Sender', label: 'BEC wire-transfer lure' },
  { file: 'compromised-gmail.eml', expected: 'Compromised Sender', label: 'Compromised real @gmail.com sender' },
];

export default function EvaluationBenchmark() {
  const [results, setResults] = useState(null);
  const [loading, setLoading] = useState(false);

  const runBenchmark = useCallback(async () => {
    setLoading(true);
    const rows = [];
    for (const fx of FIXTURES) {
      try {
        const res = await fetch(`/src/fixtures/${fx.file}`);
        if (!res.ok) throw new Error('not found');
        const raw = await res.text();
        const parsed = parseEml(raw);
        const sha = await sha256Async(raw);
        const stage1 = computeStage1Signals(parsed, parsed.arcAuthResults);
        const stage2 = computeStage2Signals(parsed.textBody, parsed.htmlBody, parsed.urls, parsed.attachments);
        const verdict = calibrateVerdict(stage1, stage2, parsed);
        rows.push({ ...fx, actual: verdict.verdict, correct: verdict.verdict === fx.expected, sha, risk: verdict.combinedRisk });
      } catch (e) {
        rows.push({ ...fx, actual: 'Error', correct: false, error: e.message, sha: null, risk: null });
      }
    }
    setResults(rows);
    setLoading(false);
  }, []);

  const metrics = computeMetrics(results);

  return (
    <div className="space-y-5">
      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Evaluation Benchmark</h3>
        <p className="text-xs text-soc-500 mb-3">Runs all 6 built-in fixtures through the offline pipeline and scores against ground-truth labels.</p>
        <button onClick={runBenchmark} disabled={loading} className="btn-primary">
          {loading ? <Loader2 size={18} className="animate-spin mr-2" /> : <Play size={18} />} Run Benchmark
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
        {[
          { label: 'Precision', value: metrics.precision },
          { label: 'Recall', value: metrics.recall },
          { label: 'F1 Score', value: metrics.f1 },
          { label: 'Accuracy', value: metrics.accuracy },
        ].map((m) => (
          <div key={m.label} className="card p-3">
            <div className="text-[10px] uppercase tracking-wider text-soc-500 mb-1">{m.label}</div>
            <div className="text-2xl font-mono text-soc-200">{m.value}%</div>
          </div>
        ))}
      </div>

      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Per-Fixture Results</h3>
        {!results ? (
          <div className="text-center py-8 text-soc-500 text-sm">Run the benchmark to evaluate detection across all fixtures.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm border-collapse">
              <thead>
                <tr className="border-b border-soc-800 text-[10px] uppercase tracking-wider text-soc-500">
                  <th className="pb-3 pl-2 text-left">Fixture</th>
                  <th className="pb-3 pl-2 text-left">Expected</th>
                  <th className="pb-3 pl-2 text-left">Actual</th>
                  <th className="pb-3 pl-2 text-left">Match</th>
                  <th className="pb-3 pl-2 text-left">Risk</th>
                </tr>
              </thead>
              <tbody>
                {results.map((r) => (
                  <tr key={r.file} className={`border-b border-soc-800/50 ${r.correct ? '' : 'bg-danger-600/10'}`}>
                    <td className="p-2 pl-2 text-xs text-soc-300">{r.label}</td>
                    <td className="p-2 pl-2 text-xs font-mono text-soc-300">{r.expected}</td>
                    <td className="p-2 pl-2 text-xs font-mono">{verdictColorText(r.actual)}</td>
                    <td className="p-2 pl-2 text-xs font-mono">{r.correct ? <CheckCircle size={12} className="text-success-500" /> : <AlertTriangle size={12} className="text-danger-500" />}</td>
                    <td className="p-2 pl-2 text-xs font-mono text-soc-400">{r.risk !== null ? r.risk + '/100' : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {results && results.some((r) => r.error) && (
          <div className="mt-3 p-3 rounded bg-danger-600/10 border border-danger-600/30 text-danger-300 text-xs">
            <AlertTriangle size={14} className="mr-1" /> Some fixtures failed to load: {results.filter((r) => r.error).map((r) => r.file).join(', ')}
          </div>
        )}
      </div>

      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Notes</h3>
        <ul className="text-xs text-soc-400 space-y-1 list-disc pl-5">
          <li>Ground truth is set by fixture design, not live threat intelligence.</li>
          <li>Metrics are computed over the 6-sample fixture set only — illustrative, not production-grade.</li>
          <li>"Likely Real" is withheld whenever core auth fails or sender/link domains conflict.</li>
        </ul>
      </div>
    </div>
  );

  function computeMetrics(data) {
    if (!data || data.length === 0) return { precision: 0, recall: 0, f1: 0, accuracy: 0 };
    const valid = data.filter((r) => r.error == null);
    if (valid.length === 0) return { precision: 0, recall: 0, f1: 0, accuracy: 0 };
    const correct = valid.filter((r) => r.correct).length;
    const accuracy = Math.round((correct / valid.length) * 100);
    // Treat "Likely Fake / Phishing" + "Compromised Sender" as positive (malicious)
    const posActual = ['Likely Fake / Phishing', 'Compromised Sender'];
    let tp = 0, fp = 0, fn = 0;
    valid.forEach((r) => {
      const predMal = posActual.includes(r.actual);
      const expMal = posActual.includes(r.expected);
      if (predMal && expMal) tp++;
      else if (predMal && !expMal) fp++;
      else if (!predMal && expMal) fn++;
    });
    const precision = tp + fp === 0 ? 0 : Math.round((tp / (tp + fp)) * 100);
    const recall = tp + fn === 0 ? 0 : Math.round((tp / (tp + fn)) * 100);
    const f1 = precision + recall === 0 ? 0 : Math.round((2 * precision * recall) / (precision + recall) / 100 * 100);
    return { precision, recall, f1, accuracy };
  }

  function verdictColorText(v) {
    const map = {
      'Likely Real': 'text-success-400',
      'Suspicious / Unverified': 'text-amber-400',
      'Compromised Sender': 'text-amber-500',
      'Likely Fake / Phishing': 'text-danger-400',
    };
    return <span className={`font-medium ${map[v] || 'text-soc-400'}`}>{v}</span>;
  }
}
