import React, { useEffect, useState } from 'react';

const RISK_LEVELS = {
  Critical: { color: '#EF4444', glow: 'rgba(239,68,68,0.4)' },
  High:     { color: '#F97316', glow: 'rgba(249,115,22,0.4)' },
  Medium:   { color: '#F59E0B', glow: 'rgba(245,158,11,0.4)' },
  Low:      { color: '#10B981', glow: 'rgba(16,185,129,0.4)' },
  Info:     { color: '#3B82F6', glow: 'rgba(59,130,246,0.4)' },
};

/**
 * Speedometer Gauge
 * Arc spans from 225° to -45° (270° total sweep, clockwise)
 * At score=0  → needle at 225° (bottom-left)
 * At score=100 → needle at -45° (bottom-right)
 *
 * SVG coordinate: 0° = 3 o'clock, angles go clockwise
 * We use the standard SVG arc path approach with polar coords.
 */

function polarToCartesian(cx, cy, r, angleDeg) {
  const rad = (angleDeg - 90) * (Math.PI / 180);
  return {
    x: cx + r * Math.cos(rad),
    y: cy + r * Math.sin(rad),
  };
}

function describeArc(cx, cy, r, startAngle, endAngle) {
  const start = polarToCartesian(cx, cy, r, endAngle);
  const end = polarToCartesian(cx, cy, r, startAngle);
  const largeArc = endAngle - startAngle <= 180 ? '0' : '1';
  return `M ${start.x} ${start.y} A ${r} ${r} 0 ${largeArc} 0 ${end.x} ${end.y}`;
}

export default function Speedometer({ score = 0, riskLevel = 'Info' }) {
  const [displayScore, setDisplayScore] = useState(0);

  // Animate score count-up on mount/change
  useEffect(() => {
    let frame;
    const start = performance.now();
    const from = 0;
    const to = score;
    const duration = 1000;
    const animate = (now) => {
      const elapsed = now - start;
      const t = Math.min(elapsed / duration, 1);
      // Ease out cubic
      const eased = 1 - Math.pow(1 - t, 3);
      setDisplayScore(Math.round(from + (to - from) * eased));
      if (t < 1) frame = requestAnimationFrame(animate);
    };
    frame = requestAnimationFrame(animate);
    return () => cancelAnimationFrame(frame);
  }, [score]);

  const cx = 100;
  const cy = 95;
  const radius = 72;

  // Gauge arc: 135° → 405° (= -45° to 225° sweep of 270°)
  const START_ANGLE = 135;
  const END_ANGLE = 405; // 405 = -45 + 360

  // Needle angle: maps score 0→100 to 135°→405°
  const needleAngle = START_ANGLE + (displayScore / 100) * 270;

  // Needle tip and tail in polar coords
  const tip = polarToCartesian(cx, cy, radius - 8, needleAngle);
  const tail = polarToCartesian(cx, cy, 14, needleAngle + 180);

  // Segment colors with their angle ranges
  const segments = [
    { from: 135, to: 189, color: '#3B82F6' }, // Info  (0-20%)
    { from: 189, to: 243, color: '#10B981' }, // Low   (20-40%)
    { from: 243, to: 297, color: '#F59E0B' }, // Medium(40-60%)
    { from: 297, to: 351, color: '#F97316' }, // High  (60-80%)
    { from: 351, to: 405, color: '#EF4444' }, // Crit  (80-100%)
  ];

  const levelConfig = RISK_LEVELS[riskLevel] || RISK_LEVELS.Info;

  return (
    <div className="flex flex-col items-center py-2">
      <svg
        viewBox="0 0 200 160"
        className="w-56 h-44"
        aria-label={`Risk gauge: ${score}%`}
      >
        <defs>
          <filter id="needleGlow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <filter id="scoreGlow">
            <feGaussianBlur stdDeviation="3" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Track background */}
        <path
          d={describeArc(cx, cy, radius, START_ANGLE, END_ANGLE)}
          fill="none"
          stroke="rgba(255,255,255,0.07)"
          strokeWidth="12"
          strokeLinecap="round"
        />

        {/* Coloured segments */}
        {segments.map((seg, i) => (
          <path
            key={i}
            d={describeArc(cx, cy, radius, seg.from, seg.to)}
            fill="none"
            stroke={seg.color}
            strokeWidth="10"
            strokeLinecap="round"
            opacity="0.85"
          />
        ))}

        {/* Active score fill overlay */}
        <path
          d={describeArc(cx, cy, radius, START_ANGLE, needleAngle)}
          fill="none"
          stroke={levelConfig.color}
          strokeWidth="10"
          strokeLinecap="round"
          style={{ filter: `drop-shadow(0 0 6px ${levelConfig.glow})` }}
        />

        {/* Tick marks */}
        {[0, 25, 50, 75, 100].map((pct) => {
          const angle = START_ANGLE + (pct / 100) * 270;
          const outer = polarToCartesian(cx, cy, radius + 8, angle);
          const inner = polarToCartesian(cx, cy, radius - 18, angle);
          return (
            <line
              key={pct}
              x1={inner.x} y1={inner.y}
              x2={outer.x} y2={outer.y}
              stroke="rgba(255,255,255,0.25)"
              strokeWidth="1.5"
            />
          );
        })}

        {/* Tick labels */}
        {[
          { pct: 0, label: '0' },
          { pct: 50, label: '50' },
          { pct: 100, label: '100' },
        ].map(({ pct, label }) => {
          const angle = START_ANGLE + (pct / 100) * 270;
          const pos = polarToCartesian(cx, cy, radius + 18, angle);
          return (
            <text
              key={label}
              x={pos.x} y={pos.y}
              textAnchor="middle"
              dominantBaseline="middle"
              fontSize="8"
              fill="rgba(148,163,184,0.7)"
              fontFamily="JetBrains Mono, monospace"
            >
              {label}
            </text>
          );
        })}

        {/* Needle */}
        <line
          x1={tail.x} y1={tail.y}
          x2={tip.x}  y2={tip.y}
          stroke="white"
          strokeWidth="2.5"
          strokeLinecap="round"
          filter="url(#needleGlow)"
        />

        {/* Needle center cap */}
        <circle cx={cx} cy={cy} r="6" fill="#1E293B" stroke={levelConfig.color} strokeWidth="2" />
        <circle cx={cx} cy={cy} r="3" fill={levelConfig.color} />

        {/* Score text */}
        <text
          x={cx} y={cy + 30}
          textAnchor="middle"
          dominantBaseline="middle"
          fontSize="22"
          fontWeight="bold"
          fill="white"
          fontFamily="JetBrains Mono, monospace"
          filter="url(#scoreGlow)"
        >
          {displayScore}%
        </text>
      </svg>

      {/* Risk level badge */}
      <span
        className="px-4 py-1 rounded-full text-xs font-mono font-bold uppercase tracking-widest border"
        style={{
          color: levelConfig.color,
          borderColor: levelConfig.color,
          background: levelConfig.glow,
        }}
      >
        {riskLevel} Risk
      </span>
    </div>
  );
}
