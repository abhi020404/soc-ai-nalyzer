import React, { useState } from 'react';
import { Shield, Lock, User, Eye, EyeOff, Activity, RefreshCw } from 'lucide-react';

export default function Login({ onLoginSuccess }) {
  const [isRegister, setIsRegister] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState(null);
  const [isError, setIsError] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!username.trim() || !password.trim()) return;

    setLoading(true);
    setMessage(null);
    setIsError(false);

    try {
      if (isRegister) {
        // Register API Call
        const response = await fetch('http://localhost:8000/api/auth/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password })
        });
        
        if (response.ok) {
          setMessage("Registration successful! Please login.");
          setIsRegister(false);
          setPassword('');
        } else {
          const data = await response.json();
          setIsError(true);
          setMessage(data.detail || "Registration failed");
        }
      } else {
        // Login API Call
        // OAuth2 expects form-urlencoded payload
        const formData = new URLSearchParams();
        formData.append('username', username);
        formData.append('password', password);

        const response = await fetch('http://localhost:8000/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: formData.toString()
        });

        if (response.ok) {
          const data = await response.json();
          localStorage.setItem('token', data.access_token);
          onLoginSuccess();
        } else {
          const data = await response.json();
          setIsError(true);
          setMessage(data.detail || "Incorrect username or password");
        }
      }
    } catch (err) {
      setIsError(true);
      setMessage("Could not connect to AITCIP Authentication server");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-900 bg-[radial-gradient(ellipse_at_center,_var(--tw-gradient-stops))] from-slate-900 via-cyber-dark to-black px-4 font-mono select-none">
      
      {/* Background cyber grid effect */}
      <div className="absolute inset-0 bg-[linear-gradient(to_right,#1e293b_1px,transparent_1px),linear-gradient(to_bottom,#1e293b_1px,transparent_1px)] bg-[size:4rem_4rem] [mask-image:radial-gradient(ellipse_60%_50%_at_50%_50%,#000_70%,transparent_100%)] opacity-20 pointer-events-none" />

      <div className="w-full max-w-md glass-panel border border-slate-800 rounded-2xl p-8 shadow-2xl space-y-6 relative overflow-hidden">
        {/* Glow effect at top */}
        <div className="absolute -top-16 left-1/2 -translate-x-1/2 w-48 h-32 bg-emerald-500/10 blur-[80px] rounded-full pointer-events-none" />
        
        {/* Logo Header */}
        <div className="text-center space-y-2">
          <div className="inline-flex p-3 bg-emerald-600/10 border border-emerald-500/20 text-emerald-500 rounded-2xl shadow-glow-green">
            <Shield size={32} />
          </div>
          <div className="space-y-1">
            <h1 className="text-xl font-bold tracking-wider text-slate-100 uppercase">AITCIP Workspace</h1>
            <p className="text-[10px] text-slate-400 font-bold uppercase tracking-widest">Intelligent Threat Correlation Platform</p>
          </div>
        </div>

        {/* Form */}
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1 relative">
            <label className="text-[10px] uppercase font-bold text-slate-400">Analyst Username</label>
            <div className="flex items-center bg-slate-950/80 border border-slate-800 rounded-lg p-2.5 focus-within:border-emerald-500/40 text-xs">
              <User size={14} className="text-slate-500 mr-2" />
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Enter username"
                className="bg-transparent w-full outline-none text-slate-200"
                required
              />
            </div>
          </div>

          <div className="space-y-1 relative">
            <label className="text-[10px] uppercase font-bold text-slate-400">Security Password</label>
            <div className="flex items-center bg-slate-950/80 border border-slate-800 rounded-lg p-2.5 focus-within:border-emerald-500/40 text-xs">
              <Lock size={14} className="text-slate-500 mr-2" />
              <input
                type={showPassword ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="bg-transparent w-full outline-none text-slate-200"
                required
              />
              <button
                type="button"
                onClick={() => setShowPassword(!showPassword)}
                className="text-slate-500 hover:text-slate-350 ml-2"
              >
                {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </div>
          </div>

          {/* Messages */}
          {message && (
            <div className={`p-3 rounded-lg border text-[10px] flex items-center gap-1.5 leading-normal ${
              isError 
                ? 'bg-red-500/10 border-red-500/20 text-red-500' 
                : 'bg-emerald-500/10 border-emerald-500/20 text-emerald-500'
            }`}>
              <span>{message}</span>
            </div>
          )}

          {/* Submit */}
          <button
            type="submit"
            disabled={loading}
            className="w-full py-3 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-xs font-bold font-mono tracking-wider transition-all shadow-lg hover:shadow-glow-green flex justify-center items-center gap-1.5"
          >
            {loading ? (
              <>
                <RefreshCw size={14} className="animate-spin" /> Seeding Security Session...
              </>
            ) : (
              isRegister ? "Register Credentials" : "Authorize Session"
            )}
          </button>
        </form>

        {/* Footer Toggle */}
        <div className="text-center pt-2">
          <button
            type="button"
            onClick={() => {
              setIsRegister(!isRegister);
              setMessage(null);
              setPassword('');
            }}
            className="text-[10px] text-slate-400 hover:text-emerald-500 tracking-wide transition-colors"
          >
            {isRegister 
              ? "Already registered? Authorize terminal instead." 
              : "Need database credentials? Register new analyst."}
          </button>
        </div>
      </div>
    </div>
  );
}
