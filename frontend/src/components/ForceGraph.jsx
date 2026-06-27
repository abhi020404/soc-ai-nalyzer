import React, { useEffect, useRef, useState, useCallback } from 'react';
import { Network, Activity, ZoomIn, ZoomOut, Maximize2 } from 'lucide-react';

// ── Node type config ───────────────────────────────────────────────────────────
const NODE_CONFIG = {
  IP:            { color: '#3B82F6', bg: '#1D3461', icon: '⬡', size: 22 },
  IPv6:          { color: '#06B6D4', bg: '#0E3A47', icon: '⬡', size: 20 },
  Domain:        { color: '#10B981', bg: '#0D3327', icon: '◉', size: 20 },
  URL:           { color: '#34D399', bg: '#0D3327', icon: '↗', size: 18 },
  MD5:           { color: '#A78BFA', bg: '#2E1E5E', icon: '#', size: 18 },
  SHA256:        { color: '#8B5CF6', bg: '#2E1E5E', icon: '#', size: 20 },
  Email:         { color: '#F472B6', bg: '#4A1A3D', icon: '@', size: 18 },
  MalwareFamily: { color: '#EF4444', bg: '#450A0A', icon: '☠', size: 22 },
  ThreatActor:   { color: '#DC2626', bg: '#450A0A', icon: '⚠', size: 24 },
  Campaign:      { color: '#F59E0B', bg: '#451A03', icon: '◆', size: 20 },
  MITRE:         { color: '#F97316', bg: '#431407', icon: 'M', size: 18 },
  Vulnerability: { color: '#EC4899', bg: '#500724', icon: '!', size: 20 },
  Provider:      { color: '#6B7280', bg: '#1F2937', icon: '☁', size: 16 },
  Location:      { color: '#94A3B8', bg: '#1E293B', icon: '⊕', size: 16 },
  Registrar:     { color: '#7C3AED', bg: '#2E1065', icon: 'R', size: 16 },
  Actor:         { color: '#FCA5A5', bg: '#450A0A', icon: '⚑', size: 18 },
  default:       { color: '#64748B', bg: '#1E293B', icon: '●', size: 16 },
};

function getNodeConfig(type) {
  return NODE_CONFIG[type] || NODE_CONFIG.default;
}

// ── Physics constants ──────────────────────────────────────────────────────────
const PHYSICS = {
  repulsion:   6000,    // Coulomb-like repulsion between all nodes
  spring:      0.035,   // Spring attraction along edges
  springLen:   110,     // Natural edge length (px)
  gravity:     0.012,   // Centre-of-mass gravity pull
  damping:     0.78,    // Velocity damping per frame
  minDist:     50,      // Minimum allowed separation
  maxVelocity: 8,       // Cap on per-frame movement
};

function initPositions(nodes, W, H) {
  return nodes.map((n, i) => {
    if (i === 0) {
      return { ...n, x: W / 2, y: H / 2, vx: 0, vy: 0 };
    }
    // Fibonacci / sunflower pattern for even spread
    const goldenAngle = 2.3999632 * i;
    const r = 80 + i * 28;
    return {
      ...n,
      x: W / 2 + Math.cos(goldenAngle) * r + (Math.random() - 0.5) * 20,
      y: H / 2 + Math.sin(goldenAngle) * r + (Math.random() - 0.5) * 20,
      vx: 0,
      vy: 0,
    };
  });
}

// ── Main Component ─────────────────────────────────────────────────────────────
export default function ForceGraph({ graphData = { nodes: [], edges: [] }, onNodeClick }) {
  const canvasRef = useRef(null);
  const animRef   = useRef(null);
  const stateRef  = useRef({ nodes: [], edges: [], drag: null, hover: null, scale: 1, panX: 0, panY: 0 });
  const [hoveredNode, setHoveredNode] = useState(null);
  const [nodeCount, setNodeCount]     = useState(0);
  const W = 680, H = 420;

  // ── Initialise simulation when graph data changes ──────────────────────────
  useEffect(() => {
    if (!graphData?.nodes?.length) {
      stateRef.current.nodes = [];
      stateRef.current.edges = [];
      setNodeCount(0);
      return;
    }
    stateRef.current.nodes = initPositions(graphData.nodes, W, H);
    stateRef.current.edges = graphData.edges || [];
    setNodeCount(graphData.nodes.length);
  }, [graphData]);

  // ── Physics tick ───────────────────────────────────────────────────────────
  const tick = useCallback(() => {
    const S = stateRef.current;
    const nodes = S.nodes;
    const edges = S.edges;

    if (!nodes.length) {
      animRef.current = requestAnimationFrame(tick);
      return;
    }

    // Repulsion: every pair
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j];
        if (a.id === S.drag || b.id === S.drag) continue;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
        if (dist > 350) continue; // Skip far-away pairs for perf
        const force = PHYSICS.repulsion / (dist * dist);
        const nx = (dx / dist) * force;
        const ny = (dy / dist) * force;
        a.vx -= nx; a.vy -= ny;
        b.vx += nx; b.vy += ny;
      }
    }

    // Spring attraction along edges
    edges.forEach(edge => {
      const src = nodes.find(n => n.id === edge.source);
      const tgt = nodes.find(n => n.id === edge.target);
      if (!src || !tgt) return;
      const dx = tgt.x - src.x;
      const dy = tgt.y - src.y;
      const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
      const force = PHYSICS.spring * (dist - PHYSICS.springLen);
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      if (src.id !== S.drag) { src.vx += fx; src.vy += fy; }
      if (tgt.id !== S.drag) { tgt.vx -= fx; tgt.vy -= fy; }
    });

    // Gravity + integrate
    nodes.forEach(n => {
      if (n.id === S.drag) return;
      n.vx += (W / 2 - n.x) * PHYSICS.gravity;
      n.vy += (H / 2 - n.y) * PHYSICS.gravity;
      n.vx *= PHYSICS.damping;
      n.vy *= PHYSICS.damping;
      // Clamp velocity
      const speed = Math.sqrt(n.vx * n.vx + n.vy * n.vy);
      if (speed > PHYSICS.maxVelocity) { n.vx *= PHYSICS.maxVelocity / speed; n.vy *= PHYSICS.maxVelocity / speed; }
      n.x = Math.max(30, Math.min(W - 30, n.x + n.vx));
      n.y = Math.max(30, Math.min(H - 30, n.y + n.vy));
    });

    draw();
    animRef.current = requestAnimationFrame(tick);
  }, []);

  // ── Canvas draw ────────────────────────────────────────────────────────────
  const draw = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const S = stateRef.current;
    const nodes = S.nodes;
    const edges = S.edges;

    // Polyfill for older Chromium versions
    if (!ctx.roundRect) {
      ctx.roundRect = function (x, y, w, h, r) {
        const radius = Math.min(r, w / 2, h / 2);
        this.beginPath();
        this.moveTo(x + radius, y);
        this.lineTo(x + w - radius, y);
        this.quadraticCurveTo(x + w, y, x + w, y + radius);
        this.lineTo(x + w, y + h - radius);
        this.quadraticCurveTo(x + w, y + h, x + w - radius, y + h);
        this.lineTo(x + radius, y + h);
        this.quadraticCurveTo(x, y + h, x, y + h - radius);
        this.lineTo(x, y + radius);
        this.quadraticCurveTo(x, y, x + radius, y);
        this.closePath();
      };
    }

    ctx.clearRect(0, 0, canvas.width, canvas.height);

    // --- Draw edges ---
    edges.forEach(edge => {
      const src = nodes.find(n => n.id === edge.source);
      const tgt = nodes.find(n => n.id === edge.target);
      if (!src || !tgt) return;

      ctx.save();
      ctx.beginPath();
      ctx.moveTo(src.x, src.y);
      ctx.lineTo(tgt.x, tgt.y);
      ctx.strokeStyle = 'rgba(100,116,139,0.35)';
      ctx.lineWidth = 1.2;
      ctx.setLineDash([4, 4]);
      ctx.stroke();
      ctx.setLineDash([]);

      // Edge label in the middle
      const mx = (src.x + tgt.x) / 2;
      const my = (src.y + tgt.y) / 2;
      ctx.font = '8px "JetBrains Mono", monospace';
      ctx.fillStyle = 'rgba(100,116,139,0.6)';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(edge.label || '', mx, my - 5);
      ctx.restore();
    });

    // --- Draw nodes ---
    nodes.forEach((node, idx) => {
      const cfg = getNodeConfig(node.type);
      const r = idx === 0 ? cfg.size + 6 : cfg.size;  // Root node slightly bigger
      const isHovered = S.hover === node.id;
      const isDragged = S.drag === node.id;
      const isRoot = idx === 0;

      ctx.save();

      // Glow ring for high-risk / root nodes
      if (isRoot || node.risk === 'Critical') {
        const grd = ctx.createRadialGradient(node.x, node.y, r, node.x, node.y, r + 12);
        grd.addColorStop(0, `${cfg.color}55`);
        grd.addColorStop(1, 'transparent');
        ctx.beginPath();
        ctx.arc(node.x, node.y, r + 12, 0, Math.PI * 2);
        ctx.fillStyle = grd;
        ctx.fill();
      }

      // Hover ring
      if (isHovered) {
        ctx.beginPath();
        ctx.arc(node.x, node.y, r + 5, 0, Math.PI * 2);
        ctx.strokeStyle = cfg.color;
        ctx.lineWidth = 1.5;
        ctx.globalAlpha = 0.6;
        ctx.stroke();
        ctx.globalAlpha = 1;
      }

      // Node background circle
      ctx.beginPath();
      ctx.arc(node.x, node.y, r, 0, Math.PI * 2);
      ctx.fillStyle = cfg.bg;
      ctx.fill();

      // Node border
      ctx.strokeStyle = isRoot ? cfg.color : isDragged ? '#fff' : `${cfg.color}99`;
      ctx.lineWidth = isRoot ? 2.5 : 1.5;
      ctx.stroke();

      // Icon inside node
      ctx.font = `${r * 0.8}px monospace`;
      ctx.fillStyle = cfg.color;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(cfg.icon, node.x, node.y);

      // Label below node
      const label = node.label?.length > 25 ? node.label.slice(0, 22) + '…' : (node.label || node.id);
      const labelY = node.y + r + 12;

      // Label background pill
      ctx.font = isRoot ? 'bold 9px "Outfit", sans-serif' : '8.5px "Outfit", sans-serif';
      const tw = ctx.measureText(label).width;
      const padX = 5, padY = 3;
      ctx.fillStyle = 'rgba(15,23,42,0.85)';
      ctx.beginPath();
      ctx.roundRect(node.x - tw / 2 - padX, labelY - padY, tw + padX * 2, 14, 4);
      ctx.fill();

      // Label text
      ctx.fillStyle = isRoot ? '#F1F5F9' : cfg.color;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'top';
      ctx.fillText(label, node.x, labelY - 1);

      // Type badge (only on hover or root)
      if (isHovered || isRoot) {
        const typeLabel = node.type || '';
        ctx.font = '7px "JetBrains Mono", monospace';
        const tw2 = ctx.measureText(typeLabel).width;
        const ty = labelY + 13;
        ctx.fillStyle = `${cfg.color}22`;
        ctx.beginPath();
        ctx.roundRect(node.x - tw2 / 2 - 4, ty, tw2 + 8, 11, 3);
        ctx.fill();
        ctx.fillStyle = `${cfg.color}CC`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'top';
        ctx.fillText(typeLabel.toUpperCase(), node.x, ty + 2);
      }

      ctx.restore();
    });
  }, []);

  // ── Start animation loop ───────────────────────────────────────────────────
  useEffect(() => {
    animRef.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(animRef.current);
  }, [tick]);

  // ── Canvas size sync ───────────────────────────────────────────────────────
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = W * dpr;
    canvas.height = H * dpr;
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);
  }, []);

  // ── Mouse events ───────────────────────────────────────────────────────────
  const getNodeAtPos = (x, y) => {
    const nodes = stateRef.current.nodes;
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i];
      const cfg = getNodeConfig(n.type);
      const r = i === 0 ? cfg.size + 6 : cfg.size;
      const dx = x - n.x, dy = y - n.y;
      if (dx * dx + dy * dy <= (r + 6) ** 2) return n;
    }
    return null;
  };

  const onMouseMove = useCallback((e) => {
    const rect = canvasRef.current.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const S = stateRef.current;

    if (S.drag) {
      const node = S.nodes.find(n => n.id === S.drag);
      if (node) { node.x = x; node.y = y; node.vx = 0; node.vy = 0; }
    } else {
      const found = getNodeAtPos(x, y);
      const newHover = found?.id ?? null;
      if (newHover !== S.hover) {
        S.hover = newHover;
        setHoveredNode(found || null);
        canvasRef.current.style.cursor = found ? 'pointer' : 'grab';
      }
    }
  }, []);

  const onMouseDown = useCallback((e) => {
    const rect = canvasRef.current.getBoundingClientRect();
    const x = e.clientX - rect.left, y = e.clientY - rect.top;
    const found = getNodeAtPos(x, y);
    if (found) {
      stateRef.current.drag = found.id;
      canvasRef.current.style.cursor = 'grabbing';
    }
  }, []);

  const onMouseUp = useCallback((e) => {
    const S = stateRef.current;
    if (S.drag) {
      const rect = canvasRef.current.getBoundingClientRect();
      const x = e.clientX - rect.left, y = e.clientY - rect.top;
      const found = getNodeAtPos(x, y);
      if (found && found.id === S.drag && onNodeClick) onNodeClick(found);
    }
    S.drag = null;
    canvasRef.current.style.cursor = 'grab';
  }, [onNodeClick]);

  // ── Legend items ───────────────────────────────────────────────────────────
  const legendItems = [
    { type: 'IP/Domain', color: '#3B82F6' },
    { type: 'Malware', color: '#EF4444' },
    { type: 'Campaign', color: '#F59E0B' },
    { type: 'MITRE', color: '#F97316' },
    { type: 'Actor', color: '#DC2626' },
    { type: 'Vuln', color: '#EC4899' },
  ];

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden bg-slate-50 dark:bg-[#0A0F1C] flex flex-col">
      {/* Header */}
      <div className="flex justify-between items-center px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-100/60 dark:bg-slate-900/60">
        <span className="flex items-center gap-2 text-xs font-mono font-bold text-slate-500 dark:text-slate-400">
          <Network size={13} className="text-emerald-500" />
          Threat Correlation Graph
          {nodeCount > 0 && (
            <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[9px]">
              {nodeCount} nodes
            </span>
          )}
        </span>
        <span className="flex items-center gap-1 text-[10px] font-mono text-slate-400">
          <Activity size={10} className="text-emerald-500 animate-pulse" />
          Drag nodes · Click to inspect
        </span>
      </div>

      {/* Canvas */}
      <div className="relative">
        <canvas
          ref={canvasRef}
          style={{ width: W, height: H, maxWidth: '100%', display: 'block', cursor: 'grab' }}
          onMouseMove={onMouseMove}
          onMouseDown={onMouseDown}
          onMouseUp={onMouseUp}
          onMouseLeave={() => {
            stateRef.current.drag = null;
            stateRef.current.hover = null;
            setHoveredNode(null);
          }}
        />

        {/* Empty state */}
        {nodeCount === 0 && (
          <div className="absolute inset-0 flex items-center justify-center text-slate-500 text-xs font-mono">
            No graph data yet — analyze an indicator first.
          </div>
        )}

        {/* Hover tooltip */}
        {hoveredNode && (
          <div
            className="absolute bottom-3 left-3 right-3 pointer-events-none"
          >
            <div
              className="inline-flex items-center gap-3 px-3 py-2 rounded-lg border text-xs font-mono shadow-lg backdrop-blur-sm"
              style={{
                background: 'rgba(15,23,42,0.92)',
                borderColor: `${getNodeConfig(hoveredNode.type).color}55`,
              }}
            >
              <span
                className="w-2 h-2 rounded-full flex-shrink-0"
                style={{ background: getNodeConfig(hoveredNode.type).color }}
              />
              <div>
                <span
                  className="font-bold block"
                  style={{ color: getNodeConfig(hoveredNode.type).color }}
                >
                  {hoveredNode.label}
                </span>
                <span className="text-slate-400 text-[10px]">{hoveredNode.type}</span>
              </div>
              {hoveredNode.risk && (
                <span
                  className="ml-auto px-2 py-0.5 rounded text-[9px] font-bold uppercase"
                  style={{
                    background: `${getNodeConfig(hoveredNode.type).color}20`,
                    color: getNodeConfig(hoveredNode.type).color,
                  }}
                >
                  {hoveredNode.risk}
                </span>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Legend */}
      <div className="flex flex-wrap gap-3 px-4 py-2 border-t border-slate-200 dark:border-slate-800 bg-slate-100/40 dark:bg-slate-900/40">
        {legendItems.map(item => (
          <span key={item.type} className="flex items-center gap-1 text-[9px] font-mono text-slate-400">
            <span className="w-2 h-2 rounded-full" style={{ background: item.color }} />
            {item.type}
          </span>
        ))}
      </div>
    </div>
  );
}
