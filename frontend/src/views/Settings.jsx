import React, { useState, useEffect } from 'react';
import { Key, ShieldAlert, Cpu, Check, Server, Info } from 'lucide-react';

export default function Settings() {
  const [useOllama, setUseOllama] = useState(false);
  const [ollamaUrl, setOllamaUrl] = useState('http://localhost:11434/api/generate');
  const [ollamaModel, setOllamaModel] = useState('qwen2.5:7b-instruct');
  const [vtKey, setVtKey] = useState('');
  const [abuseKey, setAbuseKey] = useState('');
  const [otxKey, setOtxKey] = useState('');
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    // Load local config mock
    const localOllama = localStorage.getItem('use_ollama') === 'true';
    const localUrl = localStorage.getItem('ollama_url') || 'http://localhost:11434/api/generate';
    const localModel = localStorage.getItem('ollama_model') || 'qwen2.5:7b-instruct';
    const localVt = localStorage.getItem('vt_key') || '';
    const localAbuse = localStorage.getItem('abuse_key') || '';
    const localOtx = localStorage.getItem('otx_key') || '';

    setUseOllama(localOllama);
    setOllamaUrl(localUrl);
    setOllamaModel(localModel);
    setVtKey(localVt);
    setAbuseKey(localAbuse);
    setOtxKey(localOtx);
  }, []);

  const handleSave = () => {
    localStorage.setItem('use_ollama', useOllama);
    localStorage.setItem('ollama_url', ollamaUrl);
    localStorage.setItem('ollama_model', ollamaModel);
    localStorage.setItem('vt_key', vtKey);
    localStorage.setItem('abuse_key', abuseKey);
    localStorage.setItem('otx_key', otxKey);
    
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  return (
    <div className="space-y-6 max-w-3xl">
      {/* Header */}
      <div>
        <h2 className="text-2xl font-bold tracking-tight">System Settings</h2>
        <p className="text-xs font-mono text-slate-400">Configure AI models, API feeds credentials, and risk engine preferences.</p>
      </div>

      <div className="glass-panel rounded-xl p-5 shadow-sm space-y-6">
        {/* 1. Threat Feed API Keys */}
        <div className="space-y-4">
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5 border-b border-slate-200 dark:border-slate-800 pb-2"><Key size={14} /> Threat Intelligence Credentials</h3>
          <div className="grid grid-cols-1 gap-4">
            <div className="space-y-1">
              <label className="text-xs font-mono text-slate-400">VirusTotal API Key</label>
              <input
                type="password"
                value={vtKey}
                onChange={(e) => setVtKey(e.target.value)}
                placeholder="Enter VT API Key v3 (Leave blank for High-Fidelity Simulation)"
                className="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-2.5 outline-none focus:border-slate-500"
              />
            </div>
            
            <div className="space-y-1">
              <label className="text-xs font-mono text-slate-400">AbuseIPDB API Key</label>
              <input
                type="password"
                value={abuseKey}
                onChange={(e) => setAbuseKey(e.target.value)}
                placeholder="Enter AbuseIPDB Key v2 (Leave blank for High-Fidelity Simulation)"
                className="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-2.5 outline-none focus:border-slate-500"
              />
            </div>

            <div className="space-y-1">
              <label className="text-xs font-mono text-slate-400">AlienVault OTX Key</label>
              <input
                type="password"
                value={otxKey}
                onChange={(e) => setOtxKey(e.target.value)}
                placeholder="Enter OTX Pulse Key v1 (Leave blank for High-Fidelity Simulation)"
                className="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-2.5 outline-none focus:border-slate-500"
              />
            </div>
          </div>
          
          <div className="flex items-start gap-2 bg-slate-100/50 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-850 p-3 rounded-lg">
            <Info size={16} className="text-blue-400 flex-shrink-0 mt-0.5" />
            <p className="text-[10px] text-slate-400 leading-normal font-mono">
              <strong>Simulated mode:</strong> When API keys are left empty, the platform automatically feeds high-fidelity, deterministic simulated data. This allows recruiters to view fully populated threat profiles instantly without requiring API keys.
            </p>
          </div>
        </div>

        {/* 2. Ollama AI Engine Settings */}
        <div className="space-y-4 pt-2">
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5 border-b border-slate-200 dark:border-slate-800 pb-2"><Cpu size={14} /> AI Narrative Engine</h3>
          
          <div className="flex items-center justify-between p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100/30 dark:bg-slate-950/20">
            <div className="space-y-0.5">
              <span className="text-xs font-bold block">Use Local Ollama LLM</span>
              <span className="text-[10px] font-mono text-slate-400">Query a running local Llama/Qwen instance for threat narratives.</span>
            </div>
            <label className="relative inline-flex items-center cursor-pointer">
              <input
                type="checkbox"
                checked={useOllama}
                onChange={(e) => setUseOllama(e.target.checked)}
                className="sr-only peer"
              />
              <div className="w-9 h-5 bg-slate-300 dark:bg-slate-700 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-emerald-600"></div>
            </label>
          </div>

          {useOllama && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1">
                <label className="text-xs font-mono text-slate-400">Ollama API URL</label>
                <input
                  type="text"
                  value={ollamaUrl}
                  onChange={(e) => setOllamaUrl(e.target.value)}
                  className="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-2.5 outline-none focus:border-slate-500"
                />
              </div>
              
              <div className="space-y-1">
                <label className="text-xs font-mono text-slate-400">Target Model Tag</label>
                <input
                  type="text"
                  value={ollamaModel}
                  onChange={(e) => setOllamaModel(e.target.value)}
                  className="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-2.5 outline-none focus:border-slate-500"
                />
              </div>
            </div>
          )}

          {!useOllama && (
            <div className="flex items-start gap-2 bg-slate-100/50 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-850 p-3 rounded-lg">
              <Server size={16} className="text-emerald-500 flex-shrink-0 mt-0.5" />
              <p className="text-[10px] text-slate-400 leading-normal font-mono">
                <strong>Local Rule-Based Narrative Generator:</strong> The platform is currently configured to use our premium rule-based threat narrative logic. It will automatically explain the indicator findings in structured markdown logs.
              </p>
            </div>
          )}
        </div>

        {/* 3. Threshold controls */}
        <div className="space-y-4 pt-2">
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5 border-b border-slate-200 dark:border-slate-800 pb-2"><ShieldAlert size={14} /> Risk Metric Parameters</h3>
          <div className="grid grid-cols-2 gap-4 text-xs font-mono">
            <div className="p-3 bg-slate-100/30 dark:bg-slate-950/20 border border-slate-200 dark:border-slate-850 rounded-lg">
              <span className="text-slate-400 block text-[10px]">CRITICAL THRESHOLD</span>
              <span className="font-bold text-red-500">Risk Score &gt;= 85%</span>
            </div>
            <div className="p-3 bg-slate-100/30 dark:bg-slate-950/20 border border-slate-200 dark:border-slate-850 rounded-lg">
              <span className="text-slate-400 block text-[10px]">HIGH THRESHOLD</span>
              <span className="font-bold text-orange-500">Risk Score &gt;= 60%</span>
            </div>
          </div>
        </div>

        {/* Save button */}
        <div className="flex justify-end pt-4 border-t border-slate-200 dark:border-slate-800">
          <button
            onClick={handleSave}
            className="flex items-center gap-1.5 px-6 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-mono text-xs font-bold transition-all shadow-md"
          >
            {saved ? (
              <>
                <Check size={14} /> Settings Saved
              </>
            ) : (
              'Save Configurations'
            )}
          </button>
        </div>
      </div>
    </div>
  );
}
