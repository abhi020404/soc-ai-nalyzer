import React, { useState, useEffect } from 'react';
import { Database, Search, Filter, ShieldAlert, Heart, Trash2, ChevronRight, Activity, Trash } from 'lucide-react';

export default function ArchiveList({ onSelectIoc }) {
  const [records, setRecords] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Filters
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [favFilter, setFavFilter] = useState(false);

  const fetchRecords = async () => {
    setLoading(true);
    setError(null);
    try {
      const token = localStorage.getItem('token');
      // Construct url parameters
      const params = new URLSearchParams();
      if (typeFilter) params.append('type_filter', typeFilter);
      if (riskFilter) params.append('risk_filter', riskFilter);
      if (favFilter) params.append('favorite_filter', 'true');
      if (searchQuery.trim()) params.append('search', searchQuery.trim());

      const response = await fetch(`http://localhost:8000/api/ioc/list?${params.toString()}`, {
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });
      if (response.ok) {
        const data = await response.json();
        setRecords(data);
      } else {
        setError("Failed to fetch indicators log");
      }
    } catch (err) {
      setError("Cannot communicate with SQLite backend");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchRecords();
  }, [typeFilter, riskFilter, favFilter]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    fetchRecords();
  };

  const handleToggleFavorite = async (id, e) => {
    e.stopPropagation(); // Prevent clicking row
    try {
      const token = localStorage.getItem('token');
      const response = await fetch(`http://localhost:8000/api/ioc/${id}/favorite`, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });
      if (response.ok) {
        const updated = await response.json();
        setRecords(prev => prev.map(r => r.id === id ? { ...r, is_favorite: updated.is_favorite } : r));
      }
    } catch (err) {
      console.error(err);
    }
  };

  const handleDeleteRecord = async (id, e) => {
    e.stopPropagation();
    if (!window.confirm("Are you sure you want to delete this threat investigation case?")) return;
    
    try {
      const token = localStorage.getItem('token');
      const response = await fetch(`http://localhost:8000/api/ioc/${id}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });
      if (response.ok) {
        setRecords(prev => prev.filter(r => r.id !== id));
      }
    } catch (err) {
      console.error(err);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-2xl font-bold tracking-tight">Intelligence Database</h2>
        <p className="text-xs font-mono text-slate-400">Search and manage historical threat lookup cases.</p>
      </div>

      {/* Filter and search panel */}
      <div className="glass-panel rounded-xl p-4 shadow-sm space-y-3 font-mono">
        <form onSubmit={handleSearchSubmit} className="flex gap-2">
          <div className="flex-1 bg-slate-100/60 dark:bg-slate-950 border border-slate-200 dark:border-slate-850 rounded-lg flex items-center p-2 focus-within:border-slate-500">
            <Search size={14} className="text-slate-400 mr-2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search by indicator or malware tag..."
              className="bg-transparent text-xs w-full outline-none"
            />
          </div>
          <button type="submit" className="px-4 py-2 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-xs font-bold font-mono">Query</button>
        </form>

        <div className="flex flex-wrap gap-3 items-center text-[10px] pt-1">
          <div className="flex items-center gap-1">
            <Filter size={10} className="text-slate-400" />
            <span>Type:</span>
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="bg-slate-100 dark:bg-slate-850 border border-slate-200 dark:border-slate-800 rounded px-1.5 py-0.5"
            >
              <option value="">All Types</option>
              <option value="IP">IP</option>
              <option value="IPv6">IPv6</option>
              <option value="Domain">Domain</option>
              <option value="URL">URL</option>
              <option value="MD5">MD5</option>
              <option value="SHA256">SHA256</option>
              <option value="Email">Email</option>
            </select>
          </div>

          <div className="flex items-center gap-1">
            <ShieldAlert size={10} className="text-slate-400" />
            <span>Severity:</span>
            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
              className="bg-slate-100 dark:bg-slate-850 border border-slate-200 dark:border-slate-800 rounded px-1.5 py-0.5"
            >
              <option value="">All Risks</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Info">Info</option>
            </select>
          </div>

          <button
            onClick={() => setFavFilter(!favFilter)}
            className={`flex items-center gap-1 px-2.5 py-0.5 rounded border transition-all ${
              favFilter 
                ? 'bg-red-500/10 border-red-500/30 text-red-500' 
                : 'bg-slate-100 dark:bg-slate-850 border-slate-200 dark:border-slate-800 text-slate-400'
            }`}
          >
            <Heart size={10} fill={favFilter ? "currentColor" : "none"} /> Bookmarked Cases Only
          </button>
        </div>
      </div>

      {/* Records table */}
      {loading ? (
        <div className="flex flex-col items-center justify-center py-20 space-y-2">
          <Activity size={24} className="animate-spin text-emerald-500" />
          <span className="text-xs font-mono text-slate-400">Loading cases archive...</span>
        </div>
      ) : error ? (
        <p className="text-xs font-mono text-red-500">{error}</p>
      ) : records.length === 0 ? (
        <div className="glass-panel rounded-xl p-8 text-center italic text-xs text-slate-400 font-mono">
          No lookup logs match the active query parameters.
        </div>
      ) : (
        <div className="glass-panel rounded-xl overflow-hidden shadow-sm">
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="bg-slate-100/60 dark:bg-slate-900/60 text-slate-400 border-b border-slate-200 dark:border-slate-800 font-bold uppercase tracking-wider">
                  <th className="py-3 px-4">Indicator Value</th>
                  <th>Classification</th>
                  <th>Risk Score</th>
                  <th>Malware Tags</th>
                  <th>Date Modified</th>
                  <th></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-150 dark:divide-slate-850">
                {records.map(rec => (
                  <tr
                    key={rec.id}
                    onClick={() => onSelectIoc(rec.id)}
                    className="hover:bg-slate-100/50 dark:hover:bg-slate-850/50 transition-colors cursor-pointer group"
                  >
                    <td className="py-3.5 px-4 font-bold text-slate-800 dark:text-slate-200 truncate max-w-xs">{rec.value}</td>
                    <td>
                      <span className="px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-[9px] uppercase font-bold">{rec.type}</span>
                    </td>
                    <td>
                      <span className={`font-bold ${
                        rec.risk_level === 'Critical' || rec.risk_level === 'High' ? 'text-red-500' :
                        rec.risk_level === 'Medium' ? 'text-amber-500' : 'text-green-500'
                      }`}>{rec.risk_score}% ({rec.risk_level})</span>
                    </td>
                    <td>
                      <div className="flex gap-1 flex-wrap">
                        {rec.tags.slice(0, 3).map((t, i) => (
                          <span key={i} className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-850 text-[9px] text-slate-400">
                            {t}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="text-slate-400">{rec.updated_at}</td>
                    <td className="text-right pr-4">
                      <div className="flex gap-2 items-center justify-end">
                        <button
                          onClick={(e) => handleToggleFavorite(rec.id, e)}
                          className={`p-1.5 rounded bg-slate-100 hover:bg-slate-200 dark:bg-slate-850 dark:hover:bg-slate-800 transition-all ${
                            rec.is_favorite ? 'text-red-500' : 'text-slate-400'
                          }`}
                        >
                          <Heart size={12} fill={rec.is_favorite ? "currentColor" : "none"} />
                        </button>
                        <button
                          onClick={(e) => handleDeleteRecord(rec.id, e)}
                          className="p-1.5 rounded bg-slate-100 hover:bg-red-500/20 hover:text-red-500 dark:bg-slate-850 dark:hover:bg-red-900/30 text-slate-400 transition-all"
                        >
                          <Trash2 size={12} />
                        </button>
                        <ChevronRight size={14} className="text-slate-400 group-hover:translate-x-1 transition-transform" />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
