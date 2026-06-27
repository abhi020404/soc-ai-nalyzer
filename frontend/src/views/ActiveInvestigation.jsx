import React, { useState, useEffect, useCallback } from 'react';
import {
  Search, Cpu, Clock, FileDown, BookOpen, AlertTriangle,
  Database, Upload, RefreshCw, Shield, ChevronDown, ChevronUp,
  ExternalLink, Copy, Check, Star, Tag,
} from 'lucide-react';
import Speedometer from '../components/Speedometer';
import Timeline from '../components/Timeline';
import ForceGraph from '../components/ForceGraph';
import NotesManager from '../components/NotesManager';

// ── helpers ──────────────────────────────────────────────────────────────────
const API = 'http://localhost:8000';

function token() { return localStorage.getItem('token'); }

function authFetch(path, opts = {}) {
  return fetch(`${API}${path}`, {
    ...opts,
    headers: { 'Authorization': `Bearer ${token()}`, ...(opts.headers || {}) },
  });
}

const IOC_PATTERNS = [
  { re: /^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$/, label: 'IPv4 Address', type: 'IP', color: 'text-blue-400 border-blue-500/30 bg-blue-500/10' },
  { re: /^[a-fA-F0-9]{64}$/, label: 'SHA-256 Hash', type: 'SHA256', color: 'text-purple-400 border-purple-500/30 bg-purple-500/10' },
  { re: /^[a-fA-F0-9]{32}$/, label: 'MD5 Hash', type: 'MD5', color: 'text-violet-400 border-violet-500/30 bg-violet-500/10' },
  { re: /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,6}$/, label: 'Email Address', type: 'Email', color: 'text-pink-400 border-pink-500/30 bg-pink-500/10' },
  { re: /^https?:\/\/(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,6}/i, label: 'URL', type: 'URL', color: 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10' },
  { re: /^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$/, label: 'Domain Name', type: 'Domain', color: 'text-cyan-400 border-cyan-500/30 bg-cyan-500/10' },
];

function detectType(raw) {
  if (!raw?.trim()) return null;
  let v = raw.trim()
    .replace(/\[\.\]/g, '.').replace(/\(\.\)/g, '.')
    .replace(/^hxxps?:\/\//i, 'https://');
  for (const p of IOC_PATTERNS) {
    if (p.re.test(v)) return p;
  }
  return null;
}

function riskColor(level) {
  switch (level) {
    case 'Critical': return 'text-red-400';
    case 'High':     return 'text-orange-400';
    case 'Medium':   return 'text-yellow-400';
    case 'Low':      return 'text-green-400';
    default:         return 'text-blue-400';
  }
}

function riskBadge(level) {
  switch (level) {
    case 'Critical': return 'bg-red-500/15 text-red-400 border-red-500/30';
    case 'High':     return 'bg-orange-500/15 text-orange-400 border-orange-500/30';
    case 'Medium':   return 'bg-yellow-500/15 text-yellow-400 border-yellow-500/30';
    case 'Low':      return 'bg-green-500/15 text-green-400 border-green-500/30';
    default:         return 'bg-blue-500/15 text-blue-400 border-blue-500/30';
  }
}

// Simple markdown → JSX (handles ### headings, **bold**, bullet lists)
function RenderMarkdown({ text }) {
  if (!text) return null;
  const lines = text.split('\n');
  return (
    <div className="space-y-1.5 text-[11.5px] leading-relaxed font-mono text-slate-300">
      {lines.map((line, i) => {
        if (line.startsWith('### ')) return <h5 key={i} className="font-bold text-white text-sm mt-3 mb-1">{line.slice(4)}</h5>;
        if (line.startsWith('#### ')) return <h6 key={i} className="font-bold text-slate-200 mt-2">{line.slice(5)}</h6>;
        if (line.startsWith('- ') || line.startsWith('* ')) {
          const content = line.slice(2);
          return (
            <div key={i} className="flex gap-2">
              <span className="text-emerald-500 flex-shrink-0 mt-0.5">›</span>
              <span>{renderInline(content)}</span>
            </div>
          );
        }
        if (!line.trim()) return <div key={i} className="h-1" />;
        return <p key={i}>{renderInline(line)}</p>;
      })}
    </div>
  );
}

function renderInline(text) {
  const parts = [];
  const re = /\*\*(.*?)\*\*/g;
  let last = 0, m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) parts.push(text.slice(last, m.index));
    parts.push(<strong key={m.index} className="text-white font-bold">{m[1]}</strong>);
    last = re.lastIndex;
  }
  parts.push(text.slice(last));
  return parts;
}

// ── Section card wrapper ──────────────────────────────────────────────────────
function SectionCard({ title, icon: Icon, iconClass = 'text-slate-400', children, collapsible = false, defaultOpen = true }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
      <button
        onClick={() => collapsible && setOpen(o => !o)}
        className={`w-full flex justify-between items-center px-4 py-3 bg-slate-900/80 border-b border-slate-800 ${collapsible ? 'cursor-pointer hover:bg-slate-800/60' : 'cursor-default'}`}
      >
        <span className="flex items-center gap-2 text-xs font-mono font-bold uppercase tracking-wider text-slate-400">
          <Icon size={13} className={iconClass} />
          {title}
        </span>
        {collapsible && (open ? <ChevronUp size={13} className="text-slate-500" /> : <ChevronDown size={13} className="text-slate-500" />)}
      </button>
      {(!collapsible || open) && <div className="p-4">{children}</div>}
    </div>
  );
}

// ── Feed row ─────────────────────────────────────────────────────────────────
function FeedRow({ label, value, highlight = false }) {
  return (
    <div className="flex justify-between items-start py-1.5 border-b border-slate-800/60 last:border-0">
      <span className="text-slate-500 text-[11px] font-mono">{label}</span>
      <span className={`text-[11px] font-mono font-bold text-right max-w-[55%] ${highlight ? 'text-orange-400' : 'text-slate-200'}`}>{value ?? '—'}</span>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────
export default function ActiveInvestigation({ selectedIocId, onSelectIoc }) {
  const [subTab, setSubTab]           = useState('single');
  const [inputValue, setInputValue]   = useState('');
  const [detectedType, setDetectedType] = useState(null);
  const [loading, setLoading]         = useState(false);
  const [currentIoc, setCurrentIoc]   = useState(null);
  const [error, setError]             = useState(null);
  const [isDuplicate, setIsDuplicate] = useState(false);
  const [copied, setCopied]           = useState(false);

  // Batch
  const [batchFile, setBatchFile]         = useState(null);
  const [batchLoading, setBatchLoading]   = useState(false);
  const [batchResults, setBatchResults]   = useState(null);
  const [batchError, setBatchError]       = useState(null);

  // Live type detection
  useEffect(() => {
    setDetectedType(detectType(inputValue));
  }, [inputValue]);

  // Load when parent selects an IOC
  useEffect(() => {
    if (selectedIocId) fetchDetails(selectedIocId);
  }, [selectedIocId]);

  // Clipboard trigger
  useEffect(() => {
    const h = (e) => { setInputValue(e.detail); doSearch(e.detail); };
    window.addEventListener('clipboardSearchTrigger', h);
    return () => window.removeEventListener('clipboardSearchTrigger', h);
  }, []);

  const fetchDetails = async (id) => {
    setLoading(true); setError(null);
    try {
      const r = await authFetch(`/api/ioc/${id}`);
      if (r.ok) setCurrentIoc(await r.json());
      else setError('Failed to load indicator details.');
    } catch { setError('Connection error.'); }
    finally { setLoading(false); }
  };

  const doSearch = async (val, forceRefresh = false) => {
    const v = val?.trim() || inputValue.trim();
    if (!v) return;
    setLoading(true); setError(null); setIsDuplicate(false); setCurrentIoc(null);
    try {
      const r = await authFetch('/api/ioc/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ value: v, force_refresh: forceRefresh }),
      });
      if (r.ok) {
        const d = await r.json();
        setCurrentIoc(d.data);
        setIsDuplicate(!!d.duplicate);
      } else {
        const e = await r.json();
        setError(e.detail || 'Analysis failed');
      }
    } catch { setError('Network error.'); }
    finally { setLoading(false); }
  };

  const handleSubmit = (e) => { e.preventDefault(); doSearch(); };

  const handleCopyValue = () => {
    navigator.clipboard.writeText(currentIoc?.value || '');
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const handleBatchSubmit = async (e) => {
    e.preventDefault();
    if (!batchFile) return;
    setBatchLoading(true); setBatchError(null); setBatchResults(null);
    const fd = new FormData();
    fd.append('file', batchFile);
    try {
      const r = await authFetch('/api/ioc/batch', { method: 'POST', body: fd });
      if (r.ok) setBatchResults(await r.json());
      else setBatchError('Failed to process batch file.');
    } catch { setBatchError('Network error.'); }
    finally { setBatchLoading(false); }
  };

  const handleDownloadPDF = () => {
    if (!currentIoc) return;
    window.open(`${API}/api/ioc/${currentIoc.id}/pdf?token=${token()}`, '_blank');
  };

  const ioc = currentIoc;
  const norm = ioc?.normalized_data || {};
  const vt   = norm.virustotal   || {};
  const ab   = norm.abuseipdb    || {};
  const uh   = norm.urlhaus      || {};
  const gn   = norm.greynoise    || {};
  const otx  = norm.otx          || {};
  const cisa = norm.cisa_kev     || {};
  const whois = norm.whois       || {};

  return (
    <div className="space-y-5">
      {/* ── Tab selector ── */}
      <div className="flex gap-1 p-1 rounded-lg bg-slate-900 border border-slate-800 w-fit">
        {[['single', 'Single Lookup'], ['batch', 'Batch Processing']].map(([id, label]) => (
          <button
            key={id}
            onClick={() => { setSubTab(id); setError(null); }}
            className={`px-4 py-1.5 rounded-md text-xs font-mono font-bold uppercase transition-all ${subTab === id ? 'bg-slate-700 text-white shadow' : 'text-slate-400 hover:text-slate-200'}`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* ═══════════════════════ SINGLE LOOKUP VIEW ══════════════════════════ */}
      {subTab === 'single' && (
        <div className="space-y-5">

          {/* Search bar */}
          <form onSubmit={handleSubmit}>
            <div className="flex gap-2 rounded-xl border border-slate-700 bg-slate-900 p-2 shadow-lg focus-within:border-slate-500 transition-colors">
              <div className="flex-1 flex items-center gap-2 px-2">
                <Search size={16} className="text-slate-500 flex-shrink-0" />
                <input
                  type="text"
                  value={inputValue}
                  onChange={e => setInputValue(e.target.value)}
                  placeholder="Paste any IOC — IP, domain, URL, hash (MD5/SHA256), email..."
                  className="flex-1 bg-transparent text-sm outline-none font-mono text-slate-200 placeholder:text-slate-600"
                />
                {detectedType && (
                  <span className={`flex-shrink-0 px-2 py-0.5 rounded border text-[10px] font-mono font-bold uppercase ${detectedType.color}`}>
                    ✓ {detectedType.label}
                  </span>
                )}
              </div>
              <button
                type="submit"
                disabled={loading || !inputValue.trim()}
                className="px-5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 active:bg-emerald-700 text-white text-xs font-mono font-bold transition-all disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
              >
                {loading ? 'Analyzing…' : 'Analyze IOC'}
              </button>
            </div>
          </form>

          {/* Duplicate banner */}
          {isDuplicate && ioc && (
            <div className="flex items-center justify-between gap-3 px-4 py-3 rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-400 text-xs font-mono">
              <span className="flex items-center gap-2">
                <AlertTriangle size={14} />
                <span>Cached result loaded — this IOC was previously analyzed.</span>
              </span>
              <button
                onClick={() => doSearch(inputValue, true)}
                className="flex items-center gap-1 px-3 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/30 transition-all font-bold whitespace-nowrap"
              >
                <RefreshCw size={11} /> Force Re-scan
              </button>
            </div>
          )}

          {/* Error */}
          {error && (
            <div className="flex items-center gap-2 px-4 py-3 rounded-lg border border-red-500/30 bg-red-500/10 text-red-400 text-xs font-mono">
              <AlertTriangle size={14} /> {error}
            </div>
          )}

          {/* Loading skeleton */}
          {loading && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 animate-pulse">
              <div className="space-y-4">
                <div className="h-64 rounded-xl bg-slate-800/60" />
                <div className="h-40 rounded-xl bg-slate-800/60" />
              </div>
              <div className="lg:col-span-2 space-y-4">
                <div className="h-[420px] rounded-xl bg-slate-800/60" />
                <div className="h-36 rounded-xl bg-slate-800/60" />
              </div>
            </div>
          )}

          {/* ── Results ── */}
          {ioc && !loading && (
            <>
              {/* IOC header bar */}
              <div className="flex items-center justify-between gap-3 px-4 py-3 rounded-xl border border-slate-800 bg-slate-900/80">
                <div className="flex items-center gap-3 min-w-0">
                  <Shield size={16} className={riskColor(ioc.risk_level)} />
                  <span className="font-mono font-bold text-slate-200 truncate">{ioc.value}</span>
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-400 text-[10px] font-mono font-bold uppercase flex-shrink-0">
                    {ioc.type}
                  </span>
                </div>
                <div className="flex items-center gap-2 flex-shrink-0">
                  <span className={`px-2.5 py-1 rounded border text-[11px] font-mono font-bold uppercase ${riskBadge(ioc.risk_level)}`}>
                    {ioc.risk_level} — {ioc.risk_score}%
                  </span>
                  <button
                    onClick={handleCopyValue}
                    className="p-1.5 rounded border border-slate-700 hover:bg-slate-800 transition-all"
                    title="Copy IOC value"
                  >
                    {copied ? <Check size={13} className="text-emerald-400" /> : <Copy size={13} className="text-slate-400" />}
                  </button>
                  <button
                    onClick={handleDownloadPDF}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 hover:bg-slate-800 transition-all text-xs font-mono font-bold text-slate-300"
                  >
                    <FileDown size={13} /> PDF
                  </button>
                </div>
              </div>

              {/* Tags row */}
              {ioc.tags?.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {ioc.tags.map((t, i) => (
                    <span key={i} className="flex items-center gap-1 px-2 py-0.5 rounded-full border border-slate-700 bg-slate-800 text-[10px] font-mono font-bold text-slate-400">
                      <Tag size={8} /> {t}
                    </span>
                  ))}
                </div>
              )}

              {/* Main 3-col grid */}
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">

                {/* ── LEFT COLUMN ── */}
                <div className="space-y-5">

                  {/* Risk Speedometer */}
                  <SectionCard title="Risk Assessment" icon={Shield} iconClass="text-red-400">
                    <Speedometer score={ioc.risk_score} riskLevel={ioc.risk_level} />

                    {/* Score breakdown table */}
                    {norm.risk_breakdown && (
                      <div className="mt-3 pt-3 border-t border-slate-800 space-y-0.5">
                        <p className="text-[9px] uppercase font-bold text-slate-500 mb-2 tracking-widest">Signal Breakdown</p>
                        {Object.entries(norm.risk_breakdown).map(([src, info]) => {
                          if (!info?.detail) return null;
                          const score = typeof info.score === 'number' ? Math.round(info.score) : null;
                          return (
                            <div key={src} className="flex justify-between text-[10px] font-mono py-0.5">
                              <span className="text-slate-500 truncate mr-2">{src}</span>
                              <span className={`font-bold flex-shrink-0 ${score > 60 ? 'text-red-400' : score > 30 ? 'text-amber-400' : 'text-slate-400'}`}>
                                {score !== null ? `${score}%` : '—'}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </SectionCard>

                  {/* Timeline */}
                  <SectionCard title="Threat Timeline" icon={Clock} iconClass="text-blue-400" collapsible defaultOpen>
                    <Timeline normalizedData={norm} riskLevel={ioc.risk_level} />
                  </SectionCard>

                  {/* Similar IOCs */}
                  <SectionCard title="Similar Cases in Memory" icon={Database} iconClass="text-violet-400" collapsible defaultOpen>
                    {!ioc.similar_iocs?.length ? (
                      <p className="text-xs font-mono text-slate-500 italic">No similar indicators found in local database.</p>
                    ) : (
                      <div className="space-y-2">
                        {ioc.similar_iocs.map(sim => (
                          <button
                            key={sim.id}
                            onClick={() => onSelectIoc(sim.id)}
                            className="w-full text-left p-2.5 rounded-lg border border-slate-800 bg-slate-900 hover:border-slate-600 transition-all group"
                          >
                            <div className="flex justify-between items-center mb-0.5">
                              <span className="text-xs font-mono font-bold text-slate-300 truncate max-w-[60%] group-hover:text-white">{sim.value}</span>
                              <span className="text-[10px] font-bold text-emerald-400">{sim.similarity}% match</span>
                            </div>
                            <div className="flex justify-between text-[10px] font-mono text-slate-500">
                              <span>{sim.type} · {sim.risk_level}</span>
                              <span>{sim.created_at?.slice(0, 10)}</span>
                            </div>
                          </button>
                        ))}
                      </div>
                    )}
                  </SectionCard>
                </div>

                {/* ── RIGHT COLUMN (2 of 3) ── */}
                <div className="lg:col-span-2 space-y-5">

                  {/* Threat Correlation Graph */}
                  <ForceGraph
                    graphData={ioc.relationship_graph}
                    onNodeClick={(node) => {
                      if (['IP', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA256', 'Email'].includes(node.type)) {
                        setInputValue(node.id);
                      }
                    }}
                  />

                  {/* AI Narrative */}
                  <SectionCard title="AI Threat Explanation" icon={Cpu} iconClass="text-emerald-400">
                    <div className="border-l-2 border-emerald-500/40 pl-4 py-1">
                      <RenderMarkdown text={ioc.ai_summary} />
                    </div>
                  </SectionCard>

                  {/* Intelligence Feed Details */}
                  <SectionCard title="Multi-Source Intelligence Feed" icon={BookOpen} iconClass="text-blue-400" collapsible defaultOpen>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">

                      {/* VirusTotal */}
                      <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                        <p className="text-[10px] font-mono font-bold uppercase tracking-widest text-slate-500 mb-2 pb-1 border-b border-slate-800">VirusTotal</p>
                        <FeedRow label="Engine Detections" value={`${vt.positives ?? 0} / ${vt.total ?? 0}`} highlight={(vt.positives ?? 0) > 3} />
                        <FeedRow label="Harmless" value={vt.harmless ?? 0} />
                        <FeedRow label="Reputation Score" value={vt.reputation ?? 0} highlight={(vt.reputation ?? 0) < 0} />
                        {/* Detection bar */}
                        <div className="mt-2">
                          <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                            <div
                              className="h-full rounded-full transition-all duration-700"
                              style={{
                                width: `${vt.total ? Math.round((vt.positives / vt.total) * 100) : 0}%`,
                                background: (vt.positives / vt.total) > 0.1 ? '#EF4444' : '#10B981',
                              }}
                            />
                          </div>
                          <div className="text-[9px] text-slate-500 font-mono mt-1 text-right">
                            {vt.total ? Math.round((vt.positives / vt.total) * 100) : 0}% malicious ratio
                          </div>
                        </div>
                      </div>

                      {/* AbuseIPDB / URLHaus */}
                      {['IP', 'IPv6'].includes(ioc.type) && (
                        <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                          <p className="text-[10px] font-mono font-bold uppercase tracking-widest text-slate-500 mb-2 pb-1 border-b border-slate-800">AbuseIPDB</p>
                          <FeedRow label="Abuse Confidence" value={`${ab.score ?? 0}%`} highlight={(ab.score ?? 0) > 40} />
                          <FeedRow label="Community Reports" value={ab.reports ?? 0} highlight={(ab.reports ?? 0) > 50} />
                          <FeedRow label="ISP" value={ab.isp} />
                          <FeedRow label="Country" value={ab.country} />
                          <div className="mt-2">
                            <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                              <div
                                className="h-full rounded-full transition-all duration-700"
                                style={{
                                  width: `${ab.score ?? 0}%`,
                                  background: (ab.score ?? 0) > 50 ? '#EF4444' : (ab.score ?? 0) > 20 ? '#F59E0B' : '#10B981',
                                }}
                              />
                            </div>
                            <div className="text-[9px] text-slate-500 font-mono mt-1 text-right">{ab.score ?? 0}% confidence</div>
                          </div>
                        </div>
                      )}

                      {['URL', 'Domain'].includes(ioc.type) && (
                        <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                          <p className="text-[10px] font-mono font-bold uppercase tracking-widest text-slate-500 mb-2 pb-1 border-b border-slate-800">URLHaus</p>
                          <FeedRow label="Blacklisted" value={uh.is_listed ? '⚠ YES' : 'Clean'} highlight={uh.is_listed} />
                          <FeedRow label="Threat Type" value={uh.threat || 'None'} highlight={!!uh.threat} />
                          <FeedRow label="Status" value={uh.status || 'N/A'} />
                        </div>
                      )}

                      {/* GreyNoise */}
                      {['IP', 'IPv6'].includes(ioc.type) && (
                        <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                          <p className="text-[10px] font-mono font-bold uppercase tracking-widest text-slate-500 mb-2 pb-1 border-b border-slate-800">GreyNoise</p>
                          <FeedRow label="Mass-Scanner Seen" value={gn.seen ? 'Yes' : 'No'} />
                          <FeedRow label="Classification" value={gn.classification || 'N/A'} highlight={gn.classification === 'malicious'} />
                          <FeedRow label="Actor" value={gn.actor || 'Unknown'} />
                          {gn.tags?.length > 0 && (
                            <div className="flex flex-wrap gap-1 mt-2">
                              {gn.tags.map((t, i) => (
                                <span key={i} className="px-1.5 py-0.5 rounded bg-slate-800 text-[9px] font-mono text-slate-400">{t}</span>
                              ))}
                            </div>
                          )}
                        </div>
                      )}

                      {/* AlienVault OTX */}
                      <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                        <p className="text-[10px] font-mono font-bold uppercase tracking-widest text-slate-500 mb-2 pb-1 border-b border-slate-800">AlienVault OTX</p>
                        <FeedRow label="Threat Pulses" value={otx.pulses_count ?? 0} highlight={(otx.pulses_count ?? 0) > 2} />
                        {otx.pulses?.slice(0, 2).map((p, i) => (
                          <div key={i} className="mt-1.5 p-1.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono">
                            <p className="font-bold text-slate-300 truncate">{p.name}</p>
                            <p className="text-slate-500 truncate">{p.description?.slice(0, 80)}</p>
                          </div>
                        ))}
                      </div>

                      {/* CISA KEV */}
                      <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                        <p className="text-[10px] font-mono font-bold uppercase tracking-widest text-slate-500 mb-2 pb-1 border-b border-slate-800">CISA KEV</p>
                        <FeedRow label="Active CVEs" value={cisa.cves?.length ?? 0} highlight={(cisa.cves?.length ?? 0) > 0} />
                        {cisa.cves?.map((c, i) => (
                          <div key={i} className="mt-1.5 p-1.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono">
                            <p className="font-bold text-red-400">{c.cveID}</p>
                            <p className="text-slate-500">{c.vendorProject} · {c.product}</p>
                          </div>
                        ))}
                      </div>

                      {/* WHOIS */}
                      {['IP', 'IPv6', 'Domain', 'URL'].includes(ioc.type) && (
                        <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 sm:col-span-2">
                          <p className="text-[10px] font-mono font-bold uppercase tracking-widest text-slate-500 mb-2 pb-1 border-b border-slate-800">WHOIS Registration</p>
                          <div className="grid grid-cols-3 gap-2">
                            <FeedRow label="Registrar" value={whois.registrar} />
                            <FeedRow label="Created" value={whois.creation_date?.slice(0, 10)} />
                            <FeedRow label="Country" value={whois.country} />
                          </div>
                        </div>
                      )}
                    </div>
                  </SectionCard>

                  {/* Analyst Case Notes */}
                  <SectionCard title="Analyst Casebook" icon={BookOpen} iconClass="text-purple-400" collapsible defaultOpen>
                    <NotesManager
                      iocId={ioc.id}
                      notes={ioc.notes || []}
                      attachments={ioc.attachments || []}
                      onNoteAdded={note => setCurrentIoc(p => ({ ...p, notes: [note, ...p.notes] }))}
                      onAttachmentUploaded={() => fetchDetails(ioc.id)}
                    />
                  </SectionCard>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* ═══════════════════════ BATCH VIEW ══════════════════════════════════ */}
      {subTab === 'batch' && (
        <div className="space-y-5">
          <form onSubmit={handleBatchSubmit}>
            <label className="flex flex-col items-center justify-center gap-3 p-10 rounded-xl border-2 border-dashed border-slate-700 bg-slate-900/50 hover:border-slate-500 cursor-pointer transition-all relative">
              <Upload size={32} className="text-slate-500" />
              <div className="text-center">
                <p className="text-sm font-bold text-slate-300">Drop or click to upload</p>
                <p className="text-xs font-mono text-slate-500 mt-0.5">CSV, TXT, or JSON — one indicator per line</p>
              </div>
              {batchFile && (
                <span className="px-3 py-1.5 rounded-lg bg-emerald-600/20 border border-emerald-500/30 text-emerald-400 text-xs font-mono font-bold">
                  ✓ {batchFile.name} ({(batchFile.size / 1024).toFixed(1)} KB)
                </span>
              )}
              <input type="file" className="absolute inset-0 opacity-0 cursor-pointer" onChange={e => setBatchFile(e.target.files[0])} />
            </label>
            <div className="flex justify-end mt-3">
              <button
                type="submit"
                disabled={batchLoading || !batchFile}
                className="px-6 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono font-bold disabled:opacity-40 transition-all"
              >
                {batchLoading ? 'Processing…' : 'Run Batch Scan'}
              </button>
            </div>
          </form>

          {batchError && <p className="text-xs font-mono text-red-400">{batchError}</p>}

          {batchResults && (
            <div className="rounded-xl border border-slate-800 bg-slate-900 overflow-hidden">
              <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800 bg-slate-900/80">
                <p className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400">Batch Results</p>
                <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] font-mono">
                  {batchResults.total_processed}/{batchResults.total_parsed} indicators resolved
                </span>
              </div>
              <div className="overflow-x-auto max-h-96">
                <table className="w-full text-xs font-mono">
                  <thead className="sticky top-0 bg-slate-900">
                    <tr className="text-slate-500 border-b border-slate-800">
                      <th className="text-left py-2 px-4 font-bold">Indicator</th>
                      <th className="text-left py-2">Type</th>
                      <th className="text-left py-2">Risk</th>
                      <th className="text-left py-2">Status</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {batchResults.items.map((item, i) => (
                      <tr key={i} className="hover:bg-slate-800/40 transition-colors">
                        <td className="py-2.5 px-4 font-bold text-slate-300 truncate max-w-xs">{item.value}</td>
                        <td className="py-2.5 uppercase text-slate-400">{item.type}</td>
                        <td className={`py-2.5 font-bold ${riskColor(item.risk_level)}`}>{item.risk_score}%</td>
                        <td className="py-2.5">
                          <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase ${
                            item.status === 'analyzed' ? 'bg-emerald-500/15 text-emerald-400' :
                            item.status === 'cached'   ? 'bg-blue-500/15 text-blue-400' :
                            'bg-red-500/15 text-red-400'
                          }`}>{item.status}</span>
                        </td>
                        <td className="py-2.5 pr-4 text-right">
                          <button
                            onClick={() => { setSubTab('single'); setInputValue(item.value); doSearch(item.value); }}
                            className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[10px] font-bold transition-all"
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
