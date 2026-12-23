/**
 * MailForensics AI — Received Hop Timeline View
 */
import { Activity, Mail, ArrowRight, Clock, AlertTriangle } from 'lucide-react';

export default function HopTimeline({ caseData }) {
  if (!caseData) {
    return (
      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Hop Timeline</h3>
        <div className="text-center py-10 text-soc-500 text-sm">Analyze a message to view the Received hop timeline.</div>
      </div>
    );
  }

  const hops = caseData.receivedList ? buildHops(caseData.receivedList) : [];

  if (hops.length === 0) {
    return (
      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Hop Timeline</h3>
        <div className="text-center py-10 text-soc-500 text-sm">No Received headers found in this message.</div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Received Hop Timeline</h3>
        <p className="text-xs text-soc-500 mb-3">Index 0 = first hop closest to the sender (headers reversed chronologically).</p>
        <div className="space-y-3">
          {hops.map((h, i) => (
            <hopRow key={i} hop={h} isLast={i === hops.length - 1} />
          ))}
        </div>
      </div>
    </div>
  );
}

function buildHops(receivedList) {
  return [...receivedList].reverse().map((raw, i) => {
    const hop = { index: i + 1, raw, relay: null, ip: null, domain: null, protocol: null, timestamp: null, delta: null, anomaly: false };
    const fromMatch = raw.match(/from\s+([^\s;(]+)(?:\s*\(([^)]*)\))?/i);
    if (fromMatch) {
      hop.relay = fromMatch[1];
      const ipMatch = raw.match(/\[([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)\]/);
      if (ipMatch) hop.ip = ipMatch[1];
    }
    const protoMatch = raw.match(/\bwith\s+([A-Za-z0-9.-]+)/i);
    if (protoMatch) hop.protocol = protoMatch[1];
    const tsMatch = raw.match(/;\s*(.+)$/);
    if (tsMatch) {
      hop.timestamp = tsMatch[1].trim();
      const d = new Date(hop.timestamp);
      if (!isNaN(d.getTime())) {
        if (hop.delta === undefined && i > 0) {
          const prev = new Date(hops[i - 1].timestamp);
          if (!isNaN(prev.getTime())) hop.delta = Math.round((d.getTime() - prev.getTime()) / 1000);
        }
        if (hop.delta !== undefined && (hop.delta < 0 || hop.delta > 86400)) hop.anomaly = true;
      }
    }
    return hop;
  });
}

function hopRow({ hop, isLast }) {
  const anomaly = hop.anomaly;
  return (
    <div className={`relative pl-8 pb-4 ${isLast ? 'pb-0' : ''}`}>
      {!isLast && (
        <div className="absolute left-0 top-3 w-0.5 h-full bg-soc-700" />
      )}
      <div className="absolute left-0 top-2 flex w-2 h-2 items-center justify-center">
        <div className={`w-2 h-2 rounded-full border-2 ${anomaly ? 'border-danger-500 bg-danger-500/20' : 'border-success-500 bg-success-500/10'}`} />
      </div>
      <div className="bg-soc-800/50 border border-soc-700 rounded-lg p-3">
        <div className="flex flex-wrap items-center gap-2 mb-1">
          <span className="text-[10px] font-bold uppercase tracking-wider text-soc-400">Hop {hop.index}</span>
          {anomaly && <span className="text-xs bg-danger-600/20 text-danger-400 border border-danger-600/50 px-1.5 py-0.5 rounded">ANOMALY</span>}
          <span className="ml-auto text-[10px] text-soc-500 font-mono">{hop.delta !== undefined ? `+${hop.delta}s` : '—'}</span>
        </div>
        <div className="space-y-1 text-sm">
          <div className="flex items-center gap-2">
            <Mail size={14} className="text-soc-600" />
            <span className="font-mono text-soc-200">{hop.relay || '—'}</span>
            {hop.ip && <span className="text-xs text-soc-500">[{hop.ip}]</span>}
          </div>
          {hop.protocol && (
            <div className="flex items-center gap-2">
              <ArrowRight size={14} className="text-soc-600" />
              <span className="text-xs text-soc-400">with {hop.protocol}</span>
            </div>
          )}
          <div className="flex items-center gap-2">
            <Clock size={14} className="text-soc-600" />
            <span className="text-xs text-soc-400">{hop.timestamp || '—'}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
