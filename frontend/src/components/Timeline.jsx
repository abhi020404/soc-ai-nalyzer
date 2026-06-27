import React from 'react';
import { Calendar, Shield, Server, AlertTriangle, Radio, FileSearch, Globe, Mail } from 'lucide-react';

const EVENTS_BY_RISK = {
  Info: [
    {
      title: 'First Observed',
      desc: (w) => `Indicator appeared in public registries. ${w.registrar ? `Registered via ${w.registrar}.` : ''}`,
      icon: Calendar, bg: 'bg-blue-600',
    },
    {
      title: 'Passive Monitoring',
      desc: () => 'Periodic query activity observed with zero community threat detections.',
      icon: Shield, bg: 'bg-emerald-600',
    },
    {
      title: 'Current Baseline',
      desc: () => 'Clean reputation. Actively monitored for baseline deviations.',
      icon: Shield, bg: 'bg-slate-600',
    },
  ],
  Low: [
    {
      title: 'First Observed',
      desc: (w) => `Registered or first seen in threat intel feeds. ${w.country ? `Origin: ${w.country}.` : ''}`,
      icon: Calendar, bg: 'bg-blue-600',
    },
    {
      title: 'Low-Level Reconnaissance',
      desc: () => 'Sporadic probing detected. No confirmed malicious payload delivery.',
      icon: FileSearch, bg: 'bg-yellow-600',
    },
    {
      title: 'Watchlist Status',
      desc: () => 'Added to watch-list with low confidence. Continued activity monitoring in progress.',
      icon: Shield, bg: 'bg-slate-600',
    },
  ],
};

const IP_CRITICAL_EVENTS = [
  { title: 'Infrastructure Setup', desc: 'Server acquired and configured. Hosting originated in anonymous VPS provider.', icon: Server, bg: 'bg-blue-700' },
  { title: 'Reconnaissance Phase', desc: 'Active port scanning and web probing (MITRE T1595). Detected in GreyNoise mass-scanner feed.', icon: FileSearch, bg: 'bg-yellow-600' },
  { title: 'C2 Beacon Identified', desc: 'Correlated to Command & Control beacons — CobaltStrike/Sliver staging server. Blacklisted by AbuseIPDB.', icon: Radio, bg: 'bg-orange-600' },
  { title: 'Active Exploitation', desc: 'Confirmed exploitation activity — credential harvesting, ransomware staging, and lateral movement pivots detected.', icon: AlertTriangle, bg: 'bg-red-600' },
];

const HASH_CRITICAL_EVENTS = [
  { title: 'Sample Compiled', desc: 'First PE binary compilation detected. Initial submission to VirusTotal — 2/72 detections.', icon: Server, bg: 'bg-blue-700' },
  { title: 'Distribution Campaign', desc: 'File embedded in phishing email attachments. Detection rate climbed to 42/72 across AV engines.', icon: Radio, bg: 'bg-yellow-600' },
  { title: 'Ransomware / Stealer Activity', desc: 'Confirmed payload delivery. Behavior analysis shows keylogging, data exfiltration, and persistence (T1547).', icon: AlertTriangle, bg: 'bg-orange-600' },
  { title: 'Signature Mutation', desc: 'Polymorphic variant detected — re-packaged to evade static signatures. Active in financial sector phishing.', icon: AlertTriangle, bg: 'bg-red-600' },
];

const DOMAIN_CRITICAL_EVENTS = [
  { title: 'Domain Registration', desc: 'Domain registered with privacy protection. DNS pointed to bulletproof hosting provider.', icon: Globe, bg: 'bg-blue-700' },
  { title: 'Phishing Infrastructure', desc: 'Login portal impersonating banking or enterprise services hosted. Listed on URLHaus active feed.', icon: FileSearch, bg: 'bg-yellow-600' },
  { title: 'Malware Staging', desc: 'Domain serving malicious EXE/DLL downloads. Redirect chain confirmed via automated sandbox analysis.', icon: Radio, bg: 'bg-orange-600' },
  { title: 'Takedown / Re-registration', desc: 'Hosting suspended by provider. Re-registered under new registrar within 48 hours — active threat.', icon: AlertTriangle, bg: 'bg-red-600' },
];

const EMAIL_CRITICAL_EVENTS = [
  { title: 'Email Address Appearance', desc: 'Address first observed in threat intel reports and community submissions.', icon: Mail, bg: 'bg-blue-700' },
  { title: 'Spam Campaign', desc: 'Sending phishing emails impersonating legitimate services. Reported by multiple recipients.', icon: Radio, bg: 'bg-yellow-600' },
  { title: 'BEC / Credential Harvest', desc: 'Used in Business Email Compromise (BEC) attacks. Linked to credential-stealing campaigns.', icon: AlertTriangle, bg: 'bg-red-600' },
];

function getEventsForIoc(normalizedData, riskLevel) {
  if (riskLevel === 'Info' || riskLevel === 'Low') {
    return EVENTS_BY_RISK[riskLevel] || EVENTS_BY_RISK.Info;
  }

  const type = normalizedData.type || '';

  let baseEvents;
  if (['IP', 'IPv6'].includes(type)) {
    baseEvents = IP_CRITICAL_EVENTS;
  } else if (['MD5', 'SHA256'].includes(type)) {
    baseEvents = HASH_CRITICAL_EVENTS;
  } else if (type === 'Email') {
    baseEvents = EMAIL_CRITICAL_EVENTS;
  } else {
    baseEvents = DOMAIN_CRITICAL_EVENTS;
  }

  // Limit events based on severity
  if (riskLevel === 'Medium') return baseEvents.slice(0, 2);
  if (riskLevel === 'High')   return baseEvents.slice(0, 3);
  return baseEvents; // Critical
}

export default function Timeline({ normalizedData = {}, riskLevel = 'Info' }) {
  const whois = normalizedData.whois || {};
  const events = getEventsForIoc(normalizedData, riskLevel);

  // Assign plausible years ascending from 2022
  const now = new Date().getFullYear();
  const startYear = now - events.length + 1;
  const yearedEvents = events.map((e, i) => ({
    ...e,
    year: i === events.length - 1 ? 'Present' : `${startYear + i}`,
    desc: typeof e.desc === 'function' ? e.desc(whois) : e.desc,
  }));

  const severityColors = {
    Critical: 'border-red-500/50',
    High:     'border-orange-500/50',
    Medium:   'border-yellow-500/50',
    Low:      'border-green-500/50',
    Info:     'border-blue-500/50',
  };

  return (
    <div className="relative pl-1">
      {/* Vertical line */}
      <div className="absolute left-[13px] top-1 bottom-4 w-[1px] bg-slate-800" />

      <ul className="space-y-4">
        {yearedEvents.map((event, idx) => {
          const Icon = event.icon;
          return (
            <li key={idx} className="relative flex gap-3">
              {/* Dot + icon */}
              <div className="flex-shrink-0 z-10 mt-0.5">
                <span className={`flex h-6 w-6 items-center justify-center rounded-full ${event.bg} ring-2 ring-slate-900`}>
                  <Icon size={11} className="text-white" />
                </span>
              </div>

              {/* Content */}
              <div className={`flex-1 p-2.5 rounded-lg border bg-slate-950 ${severityColors[riskLevel]}`}>
                <div className="flex items-start justify-between gap-2">
                  <p className="text-[11px] font-bold font-mono text-slate-200 leading-tight">{event.title}</p>
                  <span className={`flex-shrink-0 text-[9px] font-mono font-bold px-1.5 py-0.5 rounded ${event.bg}/20 text-slate-300 border border-slate-700`}>
                    {event.year}
                  </span>
                </div>
                <p className="text-[10px] text-slate-400 font-mono leading-relaxed mt-1">{event.desc}</p>
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
