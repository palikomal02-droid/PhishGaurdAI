import { useState, useCallback } from 'react';
import { Layout, ShieldAlert, Mail, Layers, FileText, Activity, BarChart3, Save, Copy, Download, RotateCcw, AlertTriangle, Info } from 'lucide-react';
import Analyzer from './components/Analyzer';
import HeadersAuth from './components/HeadersAuth';
import HopTimeline from './components/HopTimeline';
import DefangedIOCs from './components/DefangedIOCs';
import CaseHistory from './components/CaseHistory';
import EvaluationBenchmark from './components/EvaluationBenchmark';
import { exportJson, exportMarkdown } from './lib/export';

const TABS = [
  { id: 'analyzer', label: 'Analyzer & Verdict', icon: ShieldAlert },
  { id: 'headers', label: 'Headers & Auth', icon: Layers },
  { id: 'hops', label: 'Hop Timeline', icon: Activity },
  { id: 'iocs', label: 'Defanged IOCs', icon: Mail },
  { id: 'history', label: 'Case History', icon: FileText },
  { id: 'benchmark', label: 'Evaluation Benchmark', icon: BarChart3 },
];

export default function App() {
  const [activeTab, setActiveTab] = useState('analyzer');
  const [caseData, setCaseData] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleAnalysisComplete = useCallback((result) => {
    setCaseData(result);
    setActiveTab('analyzer');
    setError(null);
  }, []);

  const handleNewCase = useCallback(() => {
    setCaseData(null);
    setError(null);
    setActiveTab('analyzer');
  }, []);

  const handleExportJson = useCallback(() => {
    if (!caseData) return;
    exportJson(caseData);
  }, [caseData]);

  const handleExportMarkdown = useCallback(() => {
    if (!caseData) return;
    exportMarkdown(caseData);
  }, [caseData]);

  return (
    <div className="min-h-screen flex flex-col">
      {/* Header */}
      <header className="border-b border-soc-800 bg-soc-900/80 backdrop-blur sticky top-0 z-50">
        <div className="flex items-center justify-between px-6 py-3">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-amber-500/20 flex items-center justify-center text-amber-400 border border-amber-500/30">
              <ShieldAlert size={20} />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight">MailForensics <span className="text-amber-400">AI</span></h1>
              <p className="text-xs text-soc-400">Email Forensics • Real vs Fake / Phishing Detection</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="hidden sm:block text-xs text-soc-500">SOC Mode • Offline-First</span>
            <button
              onClick={handleNewCase}
              className="btn-outline text-xs"
              title="New Case"
            >
              <RotateCcw size={16} /> New Case
            </button>
          </div>
        </div>
      </header>

      <div className="flex flex-1 overflow-hidden">
        {/* Sidebar Navigation */}
        <nav className="w-64 border-r border-soc-800 bg-soc-900/50 flex-shrink-0">
          <div className="p-4">
            <p className="text-[10px] uppercase tracking-wider text-soc-500 mb-4 font-semibold">Navigation</p>
            <div className="space-y-1">
              {TABS.map((tab) => {
                const Icon = tab.icon;
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    onClick={() => setActiveTab(tab.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition-colors ${
                      active
                        ? 'bg-amber-500/10 border border-amber-500/30 text-amber-400 shadow-[0_0_12px_rgba(234,179,8,0.15)]'
                        : 'text-soc-400 hover:bg-soc-800 hover:text-soc-200'
                    }`}
                  >
                    <Icon size={18} />
                    {tab.label}
                  </button>
                );
              })}
            </div>
          </div>
          <div className="mt-auto p-4 border-t border-soc-800">
            <div className="card">
              <p className="text-[10px] uppercase tracking-wider text-soc-500 mb-2 font-semibold">Case Status</p>
              {caseData ? (
                <div className="flex items-center gap-2">
                  <span className={`w-2 h-2 rounded-full ${caseData.verdict.includes('Real') && !caseData.verdict.includes('Fake') ? 'bg-success-500' : caseData.verdict.includes('Compromised') ? 'bg-amber-500' : 'bg-danger-500'} animate-pulse`}></span>
                  <span className="text-xs font-medium">{caseData.caseId}</span>
                </div>
              ) : (
                <p className="text-xs text-soc-500">No active case</p>
              )}
            </div>
          </div>
        </nav>

        {/* Main Content */}
        <main className="flex-1 overflow-y-auto p-6 lg:p-8">
          {activeTab === 'analyzer' && (
            <Analyzer onComplete={handleAnalysisComplete} isLoadingProp={isLoading} setIsLoadingProp={setIsLoading} />
          )}
          {activeTab === 'headers' && <HeadersAuth caseData={caseData} />}
          {activeTab === 'hops' && <HopTimeline caseData={caseData} />}
          {activeTab === 'iocs' && <DefangedIOCs caseData={caseData} />}
          {activeTab === 'history' && <CaseHistory />}
          {activeTab === 'benchmark' && <EvaluationBenchmark />}
        </main>
      </div>

      {/* Action Bar (when case exists) */}
      {caseData && (
        <footer className="border-t border-soc-800 bg-soc-900/90 backdrop-blur p-4">
          <div className="max-w-7xl mx-auto flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-6">
            <div className="flex items-center gap-3">
              <span className="text-xs text-soc-500">SHA-256:</span>
              <code className="text-xs font-mono text-soc-300 truncate max-w-[200px]">{caseData.sha256}</code>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={handleExportJson} className="btn-outline text-sm" title="Export JSON">
                <Download size={16} /> JSON
              </button>
              <button onClick={handleExportMarkdown} className="btn-outline text-sm" title="Export Markdown Report">
                <FileText size={16} /> Report
              </button>
              <button className="btn-primary text-sm" onClick={() => navigator.clipboard.writeText(JSON.stringify(caseData, null, 2))} title="Copy to clipboard">
                <Copy size={16} /> Copy
              </button>
            </div>
          </div>
        </footer>
      )}

      {error && (
        <div className="fixed bottom-4 right-4 bg-danger-600/90 text-white px-4 py-3 rounded-lg shadow-lg flex items-center gap-3 z-[100] animate-in slide-in-from-bottom">
          <AlertTriangle size={20} />
          <div>
            <p className="text-sm font-medium">Analysis Error</p>
            <p className="text-xs opacity-90">{error.message}</p>
          </div>
          <button onClick={() => setError(null)} className="ml-2 text-xs underline">Dismiss</button>
        </div>
      )}
    </div>
  );
}
