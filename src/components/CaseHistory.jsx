/**
 * MailForensics AI — Case History View (localStorage)
 */
import { useState } from 'react';
import { Database, Trash2 } from 'lucide-react';

export default function CaseHistory() {
  const [history, setHistory] = useState(() => {
    try { return JSON.parse(localStorage.getItem('mfai_cases') || '[]'); } catch { return []; }
  });

  const clearHistory = () => {
    if (window.confirm('Clear all stored cases?')) {
      localStorage.removeItem('mfai_cases');
      setHistory([]);
    }
  };

  return (
    <div className="space-y-4">
      <div className="card">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider">Case History</h3>
          <div className="flex items-center gap-2">
            <button onClick={clearHistory} className="btn-outline text-[10px] px-2 py-1" title="Clear history">
              <Trash2 size={14} className="mr-1" /> Clear
            </button>
          </div>
        </div>
        <p className="text-xs text-soc-500 mb-3">Stored in browser localStorage (offline, client-side only). Last 50 cases kept.</p>
        {history.length === 0 ? (
          <div className="text-center py-8 text-soc-500 text-sm">
            <Database size={32} className="mx-auto mb-2 opacity-50" />
            No cases yet. Analyze a message to build history.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm border-collapse">
              <thead>
                <tr className="border-b border-soc-800 text-[10px] uppercase tracking-wider text-soc-500">
                  <th className="pb-3 pl-2 text-left">Case ID</th>
                  <th className="pb-3 pl-2 text-left">Subject</th>
                  <th className="pb-3 pl-2 text-left">Verdict</th>
                  <th className="pb-3 pl-2 text-left">Ingested (UTC)</th>
                  <th className="pb-3 pl-2 text-left">SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {history.slice(0, 20).map((c) => (
                  <tr key={c.caseId} className="border-b border-soc-800/50 hover:bg-soc-800/30">
                    <td className="p-2 pl-2 font-mono text-xs text-soc-200">{c.caseId}</td>
                    <td className="p-2 pl-2 text-xs text-soc-300 truncate max-w-xs">{c.subject || '—'}</td>
                    <td className="p-2 pl-2 text-xs font-mono">{verdictChip(c.verdict)}</td>
                    <td className="p-2 pl-2 text-xs font-mono text-soc-400">{c.ingestionTs || '—'}</td>
                    <td className="p-2 pl-2 font-mono text-xs text-soc-500 truncate">{c.sha256 || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );

  function verdictChip(v) {
    const map = {
      'Likely Real': 'text-success-400',
      'Suspicious / Unverified': 'text-amber-400',
      'Compromised Sender': 'text-amber-500',
      'Likely Fake / Phishing': 'text-danger-400',
    };
    return <span className={`font-medium ${map[v] || 'text-soc-400'}`}>{v}</span>;
  }
}
