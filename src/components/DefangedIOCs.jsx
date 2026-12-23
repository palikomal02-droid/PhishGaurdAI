/**
 * MailForensics AI — Defanged IOCs View
 */
import { Mail, Link, AlertTriangle, ShieldAlert, Copy } from 'lucide-react';

export default function DefangedIOCs({ caseData }) {
  if (!caseData) {
    return (
      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Defanged IOCs</h3>
        <div className="text-center py-10 text-soc-500 text-sm">Analyze a message to view defanged indicators.</div>
      </div>
    );
  }

  const urls = caseData.urls || [];
  const attachments = caseData.attachments || [];

  return (
    <div className="space-y-5">
      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Defanged URLs</h3>
        <p className="text-xs text-soc-500 mb-3">All URLs defanged (hxxp://, [.]) to prevent accidental clicking. Visible anchor text vs actual destination compared where extractable.</p>
        {urls.length === 0 ? (
          <div className="text-center py-6 text-soc-500 text-sm">No URLs found.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm border-collapse">
              <thead>
                <tr className="border-b border-soc-800 text-[10px] uppercase tracking-wider text-soc-500">
                  <th className="pb-3 pl-2 text-left">#</th>
                  <th className="pb-3 pl-2 text-left">Defanged URL</th>
                  <th className="pb-3 pl-2 text-left">Host</th>
                  <th className="pb-3 pl-2 text-left">Flags</th>
                  <th className="pb-3 pl-2 text-left">Actions</th>
                </tr>
              </thead>
              <tbody>
                {urls.map((u, i) => (
                  <tr key={i} className="border-b border-soc-800/50 hover:bg-soc-800/30">
                    <td className="p-2 pl-2 text-soc-500 font-mono">{i + 1}</td>
                    <td className="p-2 pl-2 font-mono text-amber-300 break-all">{u.defanged || defang(u.original)}</td>
                    <td className="p-2 pl-2 text-xs font-mono text-soc-300">{u.host || '—'}</td>
                    <td className="p-2 pl-2">{urlFlags(u)}</td>
                    <td className="p-2 pl-2">
                      <button className="btn-outline text-[10px] px-2 py-1" onClick={() => copyText(u.original)}>
                        <Copy size={12} className="mr-1" /> Copy
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <h3 className="text-sm font-semibold text-soc-300 uppercase tracking-wider mb-3">Attachments</h3>
        {attachments.length === 0 ? (
          <div className="text-center py-6 text-soc-500 text-sm">No attachments found.</div>
        ) : (
          <div className="space-y-2">
            {attachments.map((a, i) => (
              <div key={i} className="p-2 rounded bg-soc-900/50 border border-soc-800 flex items-center justify-between">
                <div>
                  <div className="text-sm font-mono text-soc-200">{a.filename}</div>
                  <div className="text-xs text-soc-500">{a.contentType} • {a.size} bytes • {a.transferEncoding}</div>
                </div>
                <span className={`text-xs font-mono px-2 py-1 rounded border ${attachmentRisk(a)}`}>
                  {attachmentRisk(a).includes('danger') ? 'DANGEROUS' : attachmentRisk(a).includes('suspicious') ? 'SUSPICIOUS' : 'OK'}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function defang(url) {
  return url.replace(/^https?:\/\//i, 'hxxp://').replace(/\./g, '[.]');
}

function urlFlags(u) {
  const flags = [];
  const host = u.host || '';
  if (/^xn--/.test(host)) flags.push(<span key="puny" className="text-xs bg-danger-600/20 text-danger-400 border border-danger-600/50 px-1.5 py-0.5 rounded">PUNYCODE</span>);
  else if (host.length > 0 && /[0-9]{1,3}(\.[0-9]{1,3}){3}/.test(host)) flags.push(<span key="ip" className="text-xs bg-amber-600/20 text-amber-400 border border-amber-600/50 px-1.5 py-0.5 rounded">IP HOST</span>);
  if (flags.length === 0) flags.push(<span key="ok" className="text-xs text-success-500">CLEAN</span>);
  return flags;
}

function attachmentRisk(a) {
  const name = a.filename.toLowerCase();
  const ext = name.slice(name.lastIndexOf('.'));
  const dangerous = ['.exe', '.bat', '.cmd', '.com', '.ps1', '.vbs', '.js', '.jar', '.scr', '.pif', '.hta', '.msi', '.dll', '.cpl'];
  const suspiciousMime = ['application/x-msdownload', 'application/x-executable', 'application/vnd.microsoft.portable-executable', 'application/octet-stream'];
  if (dangerous.includes(ext) || suspiciousMime.includes(a.contentType.toLowerCase())) return 'border-danger-600/50 text-danger-400 bg-danger-600/10';
  if (ext === '.zip' || ext === '.rar' || ext === '.7z' || ext === '.pdf' || ext === '.doc' || ext === '.docx' || ext === '.xls' || ext === '.xlsx') return 'border-amber-600/50 text-amber-400 bg-amber-600/10';
  return 'border-success-600/50 text-success-400 bg-success-600/10';
}

function copyText(text) {
  navigator.clipboard.writeText(text);
}
