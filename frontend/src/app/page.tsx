'use client';

import React, { useState } from 'react';
import {
  ShieldAlert, Upload, FileText, Terminal,
  Download, ChevronDown, ChevronUp, Paperclip, RefreshCw
} from 'lucide-react';

interface Indicator {
  id: string;
  name: string;
  category: string;
  weight: number;
  description: string;
  hit: boolean;
  evidence: string;
}

interface Attachment {
  filename: string;
  extension: string;
  size: number;
}

interface AnalysisResult {
  score: number;
  risk_level: string;
  indicators: Indicator[];
  summary: { critical: number; high: number; medium: number; low: number };
  parsed: {
    subject: string;
    from: string;
    plain_body: string;
    html_body: string;
    headers: Record<string, string>;
    links: string[];
    attachments: Attachment[];
  };
}

export default function Home() {
  const [activeTab, setActiveTab] = useState<'upload' | 'paste'>('upload');
  const [rawText, setRawText] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [analysisResult, setAnalysisResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  // UI state
  const [expandedCategories, setExpandedCategories] = useState<Record<string, boolean>>({
    Critical: true,
    High: true,
    Medium: false,
    Low: false,
  });
  const [previewTab, setPreviewTab] = useState<'headers' | 'body' | 'links' | 'attachments'>('body');

  const handleAnalyze = async () => {
    setLoading(true);
    setError(null);

    try {
      const formData = new FormData();
      if (activeTab === 'upload' && file) {
        formData.append('file', file);
      } else if (activeTab === 'paste' && rawText) {
        formData.append('raw_text', rawText);
      } else {
        setError('Please upload an email file or paste raw email text.');
        setLoading(false);
        return;
      }

      const res = await fetch('http://localhost:8000/api/analyze', {
        method: 'POST',
        body: formData,
      });

      if (!res.ok) {
        const errData = await res.json();
        throw new Error(errData.detail || 'Analysis failed');
      }

      const data = await res.json();
      setAnalysisResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'An error occurred during analysis');
    } finally {
      setLoading(false);
    }
  };

  const handleExportPDF = async () => {
    if (!analysisResult) return;
    try {
      const res = await fetch('http://localhost:8000/api/report/pdf', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(analysisResult),
      });

      if (!res.ok) throw new Error('PDF generation failed');

      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'phishing_analysis_report.pdf';
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Failed to export PDF');
    }
  };

  const toggleCategory = (cat: string) => {
    setExpandedCategories(prev => ({ ...prev, [cat]: !prev[cat] }));
  };

  // Sample quick test loader
  const loadSampleEmail = () => {
    setRawText(`From: support@goog1e.com
To: victim@company.com
Subject: URGENT: Your account has been locked due to suspicious activity
Date: Fri, 25 Dec 2026 10:00:00 +0000

Dear User,

Your account will be suspended within 24h unless you verify your identity immediately!
Please click the link below to restore access:
http://192.168.1.100/login

Act now!
Support Team`);
  };

  return (
    <div className="min-h-screen bg-[#05070A] text-[#F8FAFC] font-sans antialiased selection:bg-rose-500/30 selection:text-rose-200">
      {/* Top Bar */}
      <header className="border-b border-[#1E293B] bg-[#0A0E17]/80 backdrop-blur sticky top-0 z-50 px-6 py-4 flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="w-9 h-9 rounded bg-rose-500/10 border border-rose-500/30 flex items-center justify-center text-rose-400">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <h1 className="font-mono font-bold text-sm tracking-widest text-slate-100">PHISH_GUARD // ANALYZER</h1>
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/30">v1.0.0</span>
            </div>
            <p className="text-xs text-slate-400 font-mono">Forensic EML & MSG Inspection Engine</p>
          </div>
        </div>

        <div className="flex items-center space-x-4">
          {analysisResult && (
            <button
              onClick={handleExportPDF}
              className="flex items-center space-x-2 px-4 py-2 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono border border-slate-700 transition"
            >
              <Download className="w-4 h-4 text-rose-400" />
              <span>EXPORT_REPORT.PDF</span>
            </button>
          )}
          <div className="hidden md:flex items-center space-x-2 text-xs font-mono text-slate-400 border-l border-[#1E293B] pl-4">
            <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
            <span>SYSTEM READY</span>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-6 py-8">
        {!analysisResult ? (
          /* Input / Upload View */
          <div className="max-w-2xl mx-auto mt-12">
            <div className="text-center mb-8">
              <h2 className="text-2xl font-bold tracking-tight text-slate-100 mb-2">Analyze Suspicious Email</h2>
              <p className="text-sm text-slate-400">Upload an `.eml` or `.msg` file, or paste raw email source to evaluate across 30+ indicators.</p>
            </div>

            <div className="bg-[#0A0E17] border border-[#1E293B] rounded-lg p-6 shadow-2xl">
              {/* Tabs */}
              <div className="flex border-b border-[#1E293B] mb-6">
                <button
                  onClick={() => setActiveTab('upload')}
                  className={`pb-3 px-4 text-xs font-mono transition border-b-2 flex items-center space-x-2 ${
                    activeTab === 'upload'
                      ? 'border-rose-500 text-rose-400'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Upload className="w-4 h-4" />
                  <span>FILE_UPLOAD (.EML / .MSG)</span>
                </button>
                <button
                  onClick={() => setActiveTab('paste')}
                  className={`pb-3 px-4 text-xs font-mono transition border-b-2 flex items-center space-x-2 ${
                    activeTab === 'paste'
                      ? 'border-rose-500 text-rose-400'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Terminal className="w-4 h-4" />
                  <span>RAW_TEXT_INPUT</span>
                </button>
              </div>

              {error && (
                <div className="mb-6 p-4 rounded bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs font-mono">
                  {error}
                </div>
              )}

              {activeTab === 'upload' ? (
                <div className="space-y-6">
                  <div className="border-2 border-dashed border-[#1E293B] hover:border-slate-700 rounded-lg p-8 text-center transition cursor-pointer bg-[#05070A]/50 relative">
                    <input
                      type="file"
                      accept=".eml,.msg,.txt"
                      onChange={(e) => setFile(e.target.files?.[0] || null)}
                      className="absolute inset-0 opacity-0 cursor-pointer"
                    />
                    <div className="w-12 h-12 rounded-full bg-slate-800 flex items-center justify-center mx-auto mb-4 text-slate-400">
                      <FileText className="w-6 h-6 text-rose-400" />
                    </div>
                    <p className="text-sm font-mono text-slate-200 mb-1">
                      {file ? file.name : 'Drop `.eml` or `.msg` file here, or click to browse'}
                    </p>
                    <p className="text-xs text-slate-500 font-mono">Supports RFC822 EML and Outlook MSG formats</p>
                  </div>
                </div>
              ) : (
                <div className="space-y-4">
                  <textarea
                    rows={8}
                    value={rawText}
                    onChange={(e) => setRawText(e.target.value)}
                    placeholder="Paste raw email headers and body here..."
                    className="w-full bg-[#05070A] border border-[#1E293B] rounded-lg p-4 text-xs font-mono text-slate-200 focus:outline-none focus:border-rose-500/50 transition"
                  />
                  <div className="flex justify-between items-center text-xs text-slate-500 font-mono">
                    <span>Includes header inspection and link regex matching</span>
                    <button
                      onClick={loadSampleEmail}
                      className="text-rose-400 hover:underline"
                    >
                      Load Sample Phishing Email
                    </button>
                  </div>
                </div>
              )}

              <button
                onClick={handleAnalyze}
                disabled={loading}
                className="w-full mt-6 py-3 rounded bg-gradient-to-r from-rose-600 to-rose-700 hover:from-rose-500 hover:to-rose-600 text-white font-mono text-xs uppercase tracking-widest font-bold transition flex items-center justify-center space-x-2 shadow-lg shadow-rose-900/20 disabled:opacity-50"
              >
                {loading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    <span>Analyzing Indicators...</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert className="w-4 h-4" />
                    <span>Run Phishing Analysis</span>
                  </>
                )}
              </button>
            </div>
          </div>
        ) : (
          /* Dashboard Results View */
          <div className="space-y-8">
            {/* Top Overview Bar */}
            <div className="flex flex-col md:flex-row items-center justify-between bg-[#0A0E17] border border-[#1E293B] rounded-lg p-6 gap-6">
              <div className="flex items-center space-x-6">
                {/* Risk Gauge Circle */}
                <div className="relative w-28 h-28 flex items-center justify-center">
                  <svg className="w-full h-full transform -rotate-90">
                    <circle
                      cx="56"
                      cy="56"
                      r="48"
                      stroke="currentColor"
                      strokeWidth="8"
                      className="text-slate-800"
                      fill="transparent"
                    />
                    <circle
                      cx="56"
                      cy="56"
                      r="48"
                      stroke="currentColor"
                      strokeWidth="8"
                      className={
                        analysisResult.score >= 80 ? 'text-rose-500' :
                        analysisResult.score >= 60 ? 'text-amber-500' :
                        analysisResult.score >= 25 ? 'text-yellow-500' : 'text-emerald-500'
                      }
                      fill="transparent"
                      strokeDasharray={301.59}
                      strokeDashoffset={301.59 - (301.59 * analysisResult.score) / 100}
                      strokeLinecap="round"
                    />
                  </svg>
                  <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                    <span className="font-mono text-2xl font-bold text-slate-100">{analysisResult.score}</span>
                    <span className="text-[10px] font-mono text-slate-400">/ 100 PTS</span>
                  </div>
                </div>

                <div>
                  <div className="flex items-center space-x-2 mb-1">
                    <span className="text-xs font-mono text-slate-400">RISK LEVEL:</span>
                    <span className={`text-xs font-mono px-2 py-0.5 rounded font-bold uppercase tracking-wider ${
                      analysisResult.risk_level === 'Critical' ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30' :
                      analysisResult.risk_level === 'High' ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30' :
                      analysisResult.risk_level === 'Medium' ? 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/30' :
                      'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                    }`}>
                      {analysisResult.risk_level}
                    </span>
                  </div>
                  <h2 className="text-lg font-bold text-slate-100">{analysisResult.parsed.subject || 'No Subject'}</h2>
                  <p className="text-xs font-mono text-slate-400 mt-1">From: {analysisResult.parsed.from || 'Unknown'}</p>
                </div>
              </div>

              {/* Stat counters */}
              <div className="grid grid-cols-4 gap-4 text-center border-t md:border-t-0 md:border-l border-[#1E293B] pt-4 md:pt-0 md:pl-6 w-full md:w-auto">
                <div className="bg-[#05070A] p-3 rounded border border-slate-800">
                  <div className="text-rose-400 font-mono text-lg font-bold">{analysisResult.summary.critical}</div>
                  <div className="text-[10px] font-mono text-slate-500 uppercase">Critical</div>
                </div>
                <div className="bg-[#05070A] p-3 rounded border border-slate-800">
                  <div className="text-amber-400 font-mono text-lg font-bold">{analysisResult.summary.high}</div>
                  <div className="text-[10px] font-mono text-slate-500 uppercase">High</div>
                </div>
                <div className="bg-[#05070A] p-3 rounded border border-slate-800">
                  <div className="text-yellow-400 font-mono text-lg font-bold">{analysisResult.summary.medium}</div>
                  <div className="text-[10px] font-mono text-slate-500 uppercase">Medium</div>
                </div>
                <div className="bg-[#05070A] p-3 rounded border border-slate-800">
                  <div className="text-slate-300 font-mono text-lg font-bold">{analysisResult.summary.low}</div>
                  <div className="text-[10px] font-mono text-slate-500 uppercase">Low</div>
                </div>
              </div>
            </div>

            {/* Main Split View */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              {/* Indicators List (7 cols) */}
              <div className="lg:col-span-7 bg-[#0A0E17] border border-[#1E293B] rounded-lg p-6">
                <div className="flex items-center justify-between mb-6">
                  <h3 className="font-mono text-sm font-bold text-slate-200 uppercase tracking-widest">Indicator Breakdown</h3>
                  <button
                    onClick={() => setAnalysisResult(null)}
                    className="text-xs font-mono text-rose-400 hover:underline"
                  >
                    Analyze Another Email
                  </button>
                </div>

                <div className="space-y-4">
                  {['Critical', 'High', 'Medium', 'Low'].map((cat) => {
                    const hits = analysisResult.indicators.filter((ind) => ind.category === cat && ind.hit);
                    const allCatInds = analysisResult.indicators.filter((ind) => ind.category === cat);
                    if (allCatInds.length === 0) return null;

                    return (
                      <div key={cat} className="border border-[#1E293B] rounded-lg overflow-hidden bg-[#05070A]">
                        <button
                          onClick={() => toggleCategory(cat)}
                          className="w-full px-4 py-3 flex items-center justify-between bg-slate-900/50 hover:bg-slate-900 transition text-left"
                        >
                          <div className="flex items-center space-x-3">
                            <span className={`w-2.5 h-2.5 rounded-full ${
                              cat === 'Critical' ? 'bg-rose-500' :
                              cat === 'High' ? 'bg-amber-500' :
                              cat === 'Medium' ? 'bg-yellow-500' : 'bg-slate-500'
                            }`} />
                            <span className="font-mono text-xs font-bold text-slate-200 uppercase">{cat} Indicators</span>
                            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-400">
                              {hits.length} / {allCatInds.length} triggered
                            </span>
                          </div>
                          {expandedCategories[cat] ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
                        </button>

                        {expandedCategories[cat] && (
                          <div className="divide-y divide-[#1E293B]">
                            {allCatInds.map((ind) => (
                              <div key={ind.id} className={`p-4 flex items-start justify-between text-xs font-mono ${ind.hit ? 'bg-rose-950/10' : ''}`}>
                                <div className="space-y-1 pr-4">
                                  <div className="flex items-center space-x-2">
                                    <span className={ind.hit ? 'text-slate-100 font-bold' : 'text-slate-500'}>{ind.name}</span>
                                    <span className="text-[10px] text-slate-500">({ind.weight} pts)</span>
                                  </div>
                                  <p className="text-slate-400 text-[11px]">{ind.hit && ind.evidence ? ind.evidence : ind.description}</p>
                                </div>
                                <div>
                                  {ind.hit ? (
                                    <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/30 text-[10px] font-bold">HIT</span>
                                  ) : (
                                    <span className="px-2 py-0.5 rounded bg-slate-800/50 text-slate-500 text-[10px]">CLEAR</span>
                                  )}
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Raw Email Inspector (5 cols) */}
              <div className="lg:col-span-5 bg-[#0A0E17] border border-[#1E293B] rounded-lg p-6 flex flex-col">
                <div className="flex items-center justify-between mb-4 border-b border-[#1E293B] pb-3">
                  <h3 className="font-mono text-sm font-bold text-slate-200 uppercase tracking-widest">Email Inspector</h3>
                  <div className="flex space-x-1">
                    {(['body', 'headers', 'links', 'attachments'] as const).map((tab) => (
                      <button
                        key={tab}
                        onClick={() => setPreviewTab(tab)}
                        className={`px-2.5 py-1 rounded text-[10px] font-mono uppercase transition ${
                          previewTab === tab
                            ? 'bg-rose-500/20 text-rose-300 border border-rose-500/30'
                            : 'text-slate-400 hover:bg-slate-800'
                        }`}
                      >
                        {tab}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="flex-1 bg-[#05070A] border border-[#1E293B] rounded-lg p-4 font-mono text-xs overflow-auto max-h-[500px]">
                  {previewTab === 'body' && (
                    <div className="whitespace-pre-wrap text-slate-300">
                      {analysisResult.parsed.plain_body || analysisResult.parsed.html_body || 'No body content parsed.'}
                    </div>
                  )}

                  {previewTab === 'headers' && (
                    <div className="space-y-2">
                      {Object.entries(analysisResult.parsed.headers || {}).map(([k, v]) => (
                        <div key={k} className="border-b border-slate-900 pb-1">
                          <span className="text-rose-400">{k}:</span> <span className="text-slate-400">{String(v)}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {previewTab === 'links' && (
                    <div className="space-y-2">
                      {analysisResult.parsed.links?.length === 0 ? (
                        <span className="text-slate-500">No links detected.</span>
                      ) : (
                        analysisResult.parsed.links?.map((link, idx) => (
                          <div key={idx} className="break-all border-b border-slate-900 pb-2 flex items-start justify-between">
                            <span className="text-blue-400">{link}</span>
                          </div>
                        ))
                      )}
                    </div>
                  )}

                  {previewTab === 'attachments' && (
                    <div className="space-y-2">
                      {analysisResult.parsed.attachments?.length === 0 ? (
                        <span className="text-slate-500">No attachments found.</span>
                      ) : (
                        analysisResult.parsed.attachments?.map((att, idx) => (
                          <div key={idx} className="p-2 bg-slate-900/50 rounded border border-slate-800 flex items-center justify-between">
                            <div className="flex items-center space-x-2">
                              <Paperclip className="w-3.5 h-3.5 text-rose-400" />
                              <span className="text-slate-200">{att.filename}</span>
                            </div>
                            <span className="text-[10px] text-slate-500">{att.extension} ({att.size}b)</span>
                          </div>
                        ))
                      )}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
