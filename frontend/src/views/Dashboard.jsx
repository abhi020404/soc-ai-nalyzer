import React, { useEffect, useState } from 'react';
import { Database, ShieldAlert, Heart, Activity, Clock, ChevronRight, ServerCrash, RefreshCw } from 'lucide-react';

export default function Dashboard({ onSelectIoc, onNavigate }) {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchStats = async () => {
    setLoading(true);
    setError(null);
    try {
      const token = localStorage.getItem('token');
      const response = await fetch('http://localhost:8000/api/dashboard/stats', {
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });
      if (response.ok) {
        const data = await response.json();
        setStats(data);
      } else {
        setError("Failed to fetch dashboard statistics");
      }
    } catch (err) {
      setError("Cannot connect to AITCIP backend service");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStats();
  }, []);

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center h-96 space-y-3">
        <Activity size={32} className="animate-spin text-emerald-500" />
        <p className="text-sm font-mono text-slate-400">Loading platform statistics...</p>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex flex-col items-center justify-center h-96 space-y-4">
        <ServerCrash size={48} className="text-red-500 animate-bounce" />
        <p className="text-sm font-mono text-red-500">{error}</p>
        <button onClick={fetchStats} className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-slate-800 text-white font-mono text-xs hover:bg-slate-700">
          <RefreshCw size={12} /> Retry
        </button>
      </div>
    );
  }

  const {
    total_investigations,
    average_risk_score,
    favorites_count,
    risk_distribution,
    type_distribution,
    recent_investigations,
    feed_health
  } = stats;

  return (
    <div className="space-y-6">
      {/* 1. Header */}
      <div className="flex justify-between items-center">
        <div>
          <h2 className="text-2xl font-bold tracking-tight">Security Command Center</h2>
          <p className="text-xs font-mono text-slate-400">Real-time indicators index and threat telemetry.</p>
        </div>
        <button onClick={fetchStats} className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-850">
          <RefreshCw size={14} className="text-slate-400 hover:text-slate-200" />
        </button>
      </div>

      {/* 2. Stats Summary Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {/* Card 1 */}
        <div className="glass-panel rounded-xl p-5 shadow-sm hover:shadow-glow-blue border-l-4 border-blue-500 transition-all flex items-center gap-4">
          <div className="p-3 bg-blue-500/10 rounded-lg text-blue-500">
            <Database size={24} />
          </div>
          <div>
            <span className="text-[10px] uppercase font-mono font-bold tracking-wider text-slate-400 block">Total Analyzed</span>
            <span className="text-3xl font-mono font-bold">{total_investigations}</span>
          </div>
        </div>

        {/* Card 2 */}
        <div className="glass-panel rounded-xl p-5 shadow-sm hover:shadow-glow-red border-l-4 border-red-500 transition-all flex items-center gap-4">
          <div className="p-3 bg-red-500/10 rounded-lg text-red-500">
            <ShieldAlert size={24} />
          </div>
          <div>
            <span className="text-[10px] uppercase font-mono font-bold tracking-wider text-slate-400 block">Average Risk Score</span>
            <span className="text-3xl font-mono font-bold">{average_risk_score}%</span>
          </div>
        </div>

        {/* Card 3 */}
        <div className="glass-panel rounded-xl p-5 shadow-sm hover:shadow-glow-green border-l-4 border-emerald-500 transition-all flex items-center gap-4">
          <div className="p-3 bg-emerald-500/10 rounded-lg text-emerald-500">
            <Heart size={24} />
          </div>
          <div>
            <span className="text-[10px] uppercase font-mono font-bold tracking-wider text-slate-400 block">Pinned Cases</span>
            <span className="text-3xl font-mono font-bold">{favorites_count}</span>
          </div>
        </div>
      </div>

      {/* 3. Distribution Metrics */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Risk Distribution */}
        <div className="glass-panel rounded-xl p-5 shadow-sm space-y-4">
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400">Threat Severity Distribution</h3>
          <div className="space-y-3">
            {[
              { level: 'Critical', color: 'bg-red-500', count: risk_distribution.Critical },
              { level: 'High', color: 'bg-orange-500', count: risk_distribution.High },
              { level: 'Medium', color: 'bg-yellow-500', count: risk_distribution.Medium },
              { level: 'Low', color: 'bg-green-500', count: risk_distribution.Low },
              { level: 'Info', color: 'bg-blue-400', count: risk_distribution.Info },
            ].map(row => {
              const percentage = total_investigations > 0 ? (row.count / total_investigations) * 100 : 0;
              return (
                <div key={row.level} className="space-y-1">
                  <div className="flex justify-between items-center text-xs font-mono">
                    <span className="font-bold">{row.level}</span>
                    <span className="text-slate-400">{row.count} ({Math.round(percentage)}%)</span>
                  </div>
                  <div className="w-full bg-slate-200 dark:bg-slate-800 rounded-full h-2">
                    <div className={`${row.color} h-2 rounded-full`} style={{ width: `${percentage}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* IOC Type Distribution */}
        <div className="glass-panel rounded-xl p-5 shadow-sm space-y-4">
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400">Indicators Classification</h3>
          <div className="space-y-3">
            {Object.keys(type_distribution).length === 0 ? (
              <p className="text-xs text-slate-400 italic">No indicators analyzed yet.</p>
            ) : (
              Object.entries(type_distribution).map(([type, count]) => {
                const percentage = total_investigations > 0 ? (count / total_investigations) * 100 : 0;
                return (
                  <div key={type} className="space-y-1">
                    <div className="flex justify-between items-center text-xs font-mono">
                      <span className="font-bold">{type}</span>
                      <span className="text-slate-400">{count} ({Math.round(percentage)}%)</span>
                    </div>
                    <div className="w-full bg-slate-200 dark:bg-slate-800 rounded-full h-2">
                      <div className="bg-blue-500 h-2 rounded-full" style={{ width: `${percentage}%` }} />
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>

      {/* 4. Threat Feed Health status Dashboard */}
      <div className="glass-panel rounded-xl p-5 shadow-sm space-y-4">
        <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400">Threat Intelligence Pipeline Health</h3>
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
          {Object.entries(feed_health).map(([provider, health]) => (
            <div key={provider} className="bg-slate-100/60 dark:bg-slate-950 border border-slate-200 dark:border-slate-850 rounded-lg p-3 font-mono flex flex-col justify-between">
              <div>
                <span className="text-[9px] font-bold text-slate-400 block truncate">{provider}</span>
                <span className={`text-[10px] font-bold ${
                  health.status === 'Active' ? 'text-emerald-500' : 'text-red-500'
                }`}>
                  ● {health.status}
                </span>
              </div>
              <div className="mt-3 pt-2 border-t border-slate-200 dark:border-slate-800">
                <span className="text-[9px] text-slate-400 block">Latency</span>
                <span className="text-xs font-bold">{health.latency > 0 ? `${health.latency}s` : 'Cached/0s'}</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 5. Recent Activity List */}
      <div className="glass-panel rounded-xl p-5 shadow-sm space-y-4">
        <div className="flex justify-between items-center border-b border-slate-200 dark:border-slate-850 pb-2">
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5"><Clock size={14} /> Recent Investigations Log</h3>
          <button onClick={() => onNavigate('archive')} className="text-xs font-mono text-emerald-500 hover:text-emerald-400 flex items-center">View Archive <ChevronRight size={12} /></button>
        </div>

        {recent_investigations.length === 0 ? (
          <p className="text-xs text-slate-400 italic py-4">No lookup cases found. Submit your first IOC in the Investigation page.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono">
              <thead>
                <tr className="text-slate-400 text-xs border-b border-slate-200 dark:border-slate-850">
                  <th className="py-2.5">Indicator</th>
                  <th>Type</th>
                  <th>Risk Score</th>
                  <th>Date Analyzed</th>
                  <th></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-850">
                {recent_investigations.map(item => (
                  <tr key={item.id} className="text-xs hover:bg-slate-100/50 dark:hover:bg-slate-850/50 transition-colors">
                    <td className="py-3 font-bold truncate max-w-xs">{item.value}</td>
                    <td>
                      <span className="px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 font-bold uppercase text-[9px]">{item.type}</span>
                    </td>
                    <td>
                      <span className={`font-bold ${
                        item.risk_level === 'Critical' || item.risk_level === 'High' ? 'text-red-500' :
                        item.risk_level === 'Medium' ? 'text-amber-500' : 'text-green-500'
                      }`}>{item.risk_score}% ({item.risk_level})</span>
                    </td>
                    <td className="text-slate-400">{item.updated_at}</td>
                    <td className="text-right">
                      <button onClick={() => onSelectIoc(item.id)} className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-white font-bold text-[10px] transition-all">Inspect</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
