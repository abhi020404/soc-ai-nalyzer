import React, { useState, useEffect } from 'react';
import { Shield, LayoutDashboard, Search, Archive, Settings as SettingsIcon, Sun, Moon, LogOut, Terminal, CheckCircle2 } from 'lucide-react';
import Login from './views/Login';
import Dashboard from './views/Dashboard';
import ActiveInvestigation from './views/ActiveInvestigation';
import ArchiveList from './views/ArchiveList';
import Settings from './views/Settings';

export default function App() {
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [activeTab, setActiveTab] = useState('dashboard');
  const [darkMode, setDarkMode] = useState(true); // default dark mode for SOC analysts!
  const [selectedIocId, setSelectedIocId] = useState(null);

  // Clipboard toast state
  const [clipboardIoc, setClipboardIoc] = useState('');
  const [showClipboardToast, setShowClipboardToast] = useState(false);

  // 1. Check Authentication on start
  const checkAuth = () => {
    const token = localStorage.getItem('token');
    if (token) {
      setIsAuthenticated(true);
    } else {
      setIsAuthenticated(false);
    }
  };

  useEffect(() => {
    checkAuth();
  }, []);

  // 2. Set Dark Mode class on body
  useEffect(() => {
    if (darkMode) {
      document.body.classList.add('dark');
    } else {
      document.body.classList.remove('dark');
    }
  }, [darkMode]);

  // 3. Clipboard Monitor
  useEffect(() => {
    if (!isAuthenticated) return;

    const checkClipboard = async () => {
      try {
        // Read clipboard if permission granted
        if (navigator.clipboard && navigator.clipboard.readText) {
          const text = await navigator.clipboard.readText();
          const cleanText = text.trim();
          
          if (!cleanText || cleanText === clipboardIoc) return;
          
          // Regex validation matching
          let isValidIoc = false;
          
          // Simple test for IP, Hash, Domain
          const ipPattern = /^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
          const md5Pattern = /^[a-fA-F0-9]{32}$/;
          const sha256Pattern = /^[a-fA-F0-9]{64}$/;
          const domainPattern = /^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$/;

          if (ipPattern.test(cleanText) || md5Pattern.test(cleanText) || sha256Pattern.test(cleanText) || domainPattern.test(cleanText)) {
            isValidIoc = true;
          }

          if (isValidIoc) {
            setClipboardIoc(cleanText);
            setShowClipboardToast(true);
            
            // Auto hide after 8s
            setTimeout(() => {
              setShowClipboardToast(false);
            }, 8000);
          }
        }
      } catch (err) {
        // Fail silently to avoid permission prompts on every frame
      }
    };

    window.addEventListener('focus', checkClipboard);
    return () => window.removeEventListener('focus', checkClipboard);
  }, [isAuthenticated, clipboardIoc]);

  const handleLogout = () => {
    localStorage.removeItem('token');
    setIsAuthenticated(false);
  };

  const handleSelectIoc = (id) => {
    setSelectedIocId(id);
    setActiveTab('investigate');
  };

  const handleAcceptClipboard = () => {
    setShowClipboardToast(false);
    // Open investigate view
    setActiveTab('investigate');
    // Pre-populate input in view
    // To trigger the search in ActiveInvestigation, we can set state or communicate.
    // Setting selectedIocId is the simplest if it existed, but since it is a new search,
    // we can pass it through a temporary storage, or the child view can check it.
    localStorage.setItem('clipboard_search', clipboardIoc);
    
    // Quick reload window event or state trigger
    const event = new CustomEvent('clipboardSearchTrigger', { detail: clipboardIoc });
    window.dispatchEvent(event);
  };

  if (!isAuthenticated) {
    return <Login onLoginSuccess={() => setIsAuthenticated(true)} />;
  }

  return (
    <div className="min-h-screen flex text-slate-800 dark:text-slate-100 bg-cyber-lightBg dark:bg-cyber-dark font-sans select-none">
      
      {/* 1. Left Sidebar Navigation */}
      <aside className="w-64 border-r border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-cyber-card flex flex-col justify-between select-none">
        <div>
          {/* Logo Brand */}
          <div className="flex items-center gap-2.5 px-6 py-5 border-b border-slate-200 dark:border-slate-800">
            <Shield className="text-emerald-500 shadow-glow-green" size={24} />
            <div>
              <span className="font-bold font-mono tracking-wider block text-sm">AITCIP TERMINAL</span>
              <span className="text-[9px] font-mono text-slate-400 font-bold uppercase tracking-widest">Intelligent SOC Core</span>
            </div>
          </div>

          {/* Nav List */}
          <nav className="p-4 space-y-1.5 font-mono text-xs">
            {[
              { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
              { id: 'investigate', label: 'Investigation Workspace', icon: Search },
              { id: 'archive', label: 'Case Index', icon: Archive },
              { id: 'settings', label: 'System Settings', icon: SettingsIcon }
            ].map(tab => {
              const Icon = tab.icon;
              return (
                <button
                  key={tab.id}
                  onClick={() => {
                    setActiveTab(tab.id);
                    if (tab.id !== 'investigate') setSelectedIocId(null);
                  }}
                  className={`w-full flex items-center gap-3 px-4 py-3 rounded-lg font-bold text-left transition-all ${
                    activeTab === tab.id
                      ? 'bg-slate-900 dark:bg-slate-800 text-white shadow-md'
                      : 'text-slate-500 dark:text-slate-400 hover:bg-slate-200 dark:hover:bg-slate-850 hover:text-slate-700 dark:hover:text-slate-200'
                  }`}
                >
                  <Icon size={16} />
                  <span>{tab.label}</span>
                </button>
              )
            })}
          </nav>
        </div>

        {/* User profile details and settings */}
        <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3 font-mono text-xs">
          <div className="flex justify-between items-center px-2">
            <span className="flex items-center gap-1.5 text-slate-400">
              <Terminal size={14} /> session_active
            </span>
            <button
              onClick={() => setDarkMode(!darkMode)}
              className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-200 dark:hover:bg-slate-850 transition-all"
            >
              {darkMode ? <Sun size={14} className="text-yellow-400" /> : <Moon size={14} className="text-slate-500" />}
            </button>
          </div>

          <button
            onClick={handleLogout}
            className="w-full flex items-center gap-3 px-4 py-2.5 rounded-lg font-bold text-left text-red-500 hover:bg-red-500/10 transition-all"
          >
            <LogOut size={16} />
            <span>Terminate Session</span>
          </button>
        </div>
      </aside>

      {/* 2. Main Work Panel */}
      <main className="flex-1 overflow-y-auto p-8 relative">
        <div className="max-w-6xl mx-auto">
          {activeTab === 'dashboard' && <Dashboard onSelectIoc={handleSelectIoc} onNavigate={setActiveTab} />}
          {activeTab === 'investigate' && <ActiveInvestigation selectedIocId={selectedIocId} onSelectIoc={handleSelectIoc} />}
          {activeTab === 'archive' && <ArchiveList onSelectIoc={handleSelectIoc} />}
          {activeTab === 'settings' && <Settings />}
        </div>

        {/* 3. Clipboard slide-in monitor notification toast */}
        {showClipboardToast && (
          <div className="fixed bottom-6 right-6 w-80 glass-panel border border-emerald-500/30 rounded-xl p-4 shadow-2xl animate-slide-in flex flex-col gap-3 font-mono text-xs z-50">
            <div className="flex gap-2 text-emerald-500 font-bold items-start">
              <CheckCircle2 size={16} className="mt-0.5 flex-shrink-0" />
              <div>
                <span>Copied Indicator Detected</span>
                <span className="text-[10px] text-slate-400 block truncate mt-1">Value: `{clipboardIoc}`</span>
              </div>
            </div>
            <div className="flex gap-2 justify-end border-t border-slate-200 dark:border-slate-850 pt-2.5">
              <button
                onClick={() => setShowClipboardToast(false)}
                className="px-3 py-1 rounded bg-slate-100 hover:bg-slate-200 dark:bg-slate-850 dark:hover:bg-slate-800 text-slate-400 font-bold"
              >
                Dismiss
              </button>
              <button
                onClick={handleAcceptClipboard}
                className="px-3 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white font-bold"
              >
                Analyze IOC
              </button>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
