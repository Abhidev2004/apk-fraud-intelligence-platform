import { useEffect, useCallback, useRef, useState } from 'react';
import { SigmaContainer, useLoadGraph, useRegisterEvents, useSigma } from '@react-sigma/core';
import '@react-sigma/core/lib/style.css';
import Graph from 'graphology';
import forceAtlas2 from 'graphology-layout-forceatlas2';
import circular from 'graphology-layout/circular';
import { nodeSize, nodeColor, edgeColor, MOCK_GRAPH, normalizeGraphData, NODE_TYPES, RISK_LEVELS } from './graphData';
import { NODE_COLORS } from '@/utils/colors';
import NodePanel from './NodePanel';
import { RotateCcw, Download, Filter, BarChart3 } from 'lucide-react';

// ── Graph loader inner component (must be inside SigmaContainer) ──────────
// ── Graph loader inner component (must be inside SigmaContainer) ──────────
function GraphLoader({ graphData, filters, onNodeClick, highlightedNodes }) {
  const loadGraph      = useLoadGraph();
  const registerEvents = useRegisterEvents();   // v5: returns setEventHandlers()
  const sigma          = useSigma();

  // Build and load the graphology graph
  useEffect(() => {
    if (!graphData?.nodes?.length) return;

    const g = new Graph({ multi: false, type: 'undirected' });

    const existingG = sigma.getGraph();

    graphData.nodes.forEach(n => {
      const riskFilter = !filters.risks.length || filters.risks.includes(n.risk_level) || !n.risk_level;
      const typeFilter = !filters.types.length || filters.types.includes(n.type);
      if (!riskFilter || !typeFilter) return;

      const isHighlighted = highlightedNodes.size === 0 || highlightedNodes.has(n.id);
      try {
        const existingX = existingG.hasNode(n.id) ? existingG.getNodeAttribute(n.id, 'x') : null;
        const existingY = existingG.hasNode(n.id) ? existingG.getNodeAttribute(n.id, 'y') : null;
        
        g.addNode(n.id, {
          label:         n.label,
          size:          nodeSize(n.type, n.risk_score),
          color:         isHighlighted ? nodeColor(n.type) : `${nodeColor(n.type)}55`,
          x:             existingX !== null ? existingX : Math.random() * 100 - 50,
          y:             existingY !== null ? existingY : Math.random() * 100 - 50,
          _type:         n.type,
          _riskScore:    n.risk_score,
          _riskLevel:    n.risk_level,
          _package:      n.package || n.package_name,
          _sha256:       n.sha256,
          _abuseScore:   n.abuse_score,
          _campSize:     n.campaign_size,
          _selfSigned:   n.self_signed,
          _country:      n.country,
        });
      } catch {}
    });

    graphData.edges.forEach(e => {
      if (!g.hasNode(e.source) || !g.hasNode(e.target)) return;
      try {
        if (!g.hasEdge(e.source, e.target)) {
          g.addEdge(e.source, e.target, {
            label: e.relationship,
            color: edgeColor(e.relationship),
            size:  e.relationship === 'BELONGS_TO' ? 2 : 1,
          });
        }
      } catch {}
    });

    // Layout: Only run ForceAtlas2
    forceAtlas2.assign(g, { iterations: 120, settings: forceAtlas2.inferSettings(g) });

    loadGraph(g);
  }, [graphData, filters, highlightedNodes, loadGraph]);

  // v5 API: call registerEvents() inside useEffect with stable handler
  useEffect(() => {
    registerEvents({
      clickNode: ({ node }) => {
        try {
          const g    = sigma.getGraph();
          const attr = g.getNodeAttributes(node);
          onNodeClick({
            id:            node,
            type:          attr._type,
            label:         attr.label,
            risk_score:    attr._riskScore,
            risk_level:    attr._riskLevel,
            package:       attr._package,
            sha256:        attr._sha256,
            abuse_score:   attr._abuseScore,
            campaign_size: attr._campSize,
            self_signed:   attr._selfSigned,
            country:       attr._country,
          });
        } catch(e) { console.warn('clickNode error', e); }
      },
      doubleClickStage: () => {
        onNodeClick(null);
        sigma.getCamera().animatedReset();
      },
    });
  }, [registerEvents, sigma, onNodeClick]);

  return null;
}

// ── Controls overlay ──────────────────────────────────────────────────────
function Controls({ filters, setFilters, onReset, onExport, graphData }) {
  const [open, setOpen] = useState(false);

  const toggle = (arr, val) => arr.includes(val) ? arr.filter(x => x !== val) : [...arr, val];

  return (
    <div className="absolute top-3 left-3 z-20 flex flex-col gap-2">
      {/* Filter button */}
      <button
        onClick={() => setOpen(!open)}
        className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium glass transition-colors"
        style={{ color: open ? 'var(--primary)' : 'var(--text)', border: `1px solid ${open ? 'var(--primary)' : 'var(--border)'}` }}
      >
        <Filter size={12} /> Filters
      </button>

      {open && (
        <div className="glass rounded-2xl p-4 w-52 shadow-2xl" style={{ border: '1px solid var(--border)' }}>
          {/* Node types */}
          <p className="text-[10px] uppercase tracking-wider font-semibold mb-2" style={{ color: 'var(--muted)' }}>Node Types</p>
          <div className="space-y-1 mb-3">
            {NODE_TYPES.map(t => (
              <label key={t} className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox"
                  checked={!filters.types.length || filters.types.includes(t)}
                  onChange={() => setFilters(f => ({ ...f, types: toggle(f.types, t) }))}
                  className="w-3.5 h-3.5 rounded"
                  style={{ accentColor: NODE_COLORS[t] || 'var(--primary)' }}
                />
                <span className="flex items-center gap-1.5 text-xs" style={{ color: 'var(--text)' }}>
                  <span className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: NODE_COLORS[t] || '#6366f1' }} />
                  {t}
                </span>
              </label>
            ))}
          </div>

          {/* Risk levels */}
          <p className="text-[10px] uppercase tracking-wider font-semibold mb-2" style={{ color: 'var(--muted)' }}>Risk Level</p>
          <div className="space-y-1">
            {RISK_LEVELS.map(r => {
              const colors = { CRITICAL:'#ef4444',HIGH:'#f59e0b',MEDIUM:'#6366f1',LOW:'#10b981' };
              return (
                <label key={r} className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox"
                    checked={!filters.risks.length || filters.risks.includes(r)}
                    onChange={() => setFilters(f => ({ ...f, risks: toggle(f.risks, r) }))}
                    className="w-3.5 h-3.5 rounded"
                    style={{ accentColor: colors[r] }}
                  />
                  <span className="text-xs" style={{ color: colors[r] }}>{r}</span>
                </label>
              );
            })}
          </div>

          {/* Reset */}
          <button onClick={() => setFilters({ types: [], risks: [] })}
            className="w-full mt-3 py-1.5 rounded-lg text-xs border transition-colors hover:border-[var(--primary)] hover:text-[var(--primary)]"
            style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
            Clear filters
          </button>
        </div>
      )}

      {/* Reset layout */}
      <button onClick={onReset}
        className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium glass"
        style={{ color: 'var(--muted)', border: '1px solid var(--border)' }}
        title="Reset layout">
        <RotateCcw size={12} /> Reset
      </button>

      {/* Export */}
      <button onClick={onExport}
        className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium glass"
        style={{ color: 'var(--muted)', border: '1px solid var(--border)' }}
        title="Export PNG">
        <Download size={12} /> Export
      </button>
    </div>
  );
}

// ── Stats overlay ─────────────────────────────────────────────────────────
function StatsOverlay({ graphData }) {
  const nodes = graphData?.nodes || [];
  const edges = graphData?.edges || [];
  const campaigns  = nodes.filter(n => n.type === 'Campaign').length;
  const highRisk   = nodes.filter(n => n.risk_level === 'CRITICAL' || n.risk_level === 'HIGH').length;

  return (
    <div className="absolute top-3 right-3 z-20 flex gap-2">
      {[
        { label: 'Nodes',    value: nodes.length,  color: '#6366f1' },
        { label: 'Edges',    value: edges.length,  color: '#38bdf8' },
        { label: 'Campaigns',value: campaigns,     color: '#a855f7' },
        { label: 'High Risk',value: highRisk,      color: '#ef4444' },
      ].map(({ label, value, color }) => (
        <div key={label} className="glass rounded-xl px-3 py-1.5 text-center" style={{ border: `1px solid ${color}33` }}>
          <p className="text-base font-bold font-mono leading-tight" style={{ color }}>{value}</p>
          <p className="text-[9px] leading-tight" style={{ color: 'var(--muted)' }}>{label}</p>
        </div>
      ))}
    </div>
  );
}

// ── Legend ────────────────────────────────────────────────────────────────
function Legend() {
  return (
    <div className="absolute bottom-3 left-3 z-20 glass rounded-2xl p-3" style={{ border: '1px solid var(--border)' }}>
      <p className="text-[10px] uppercase tracking-wider font-semibold mb-2" style={{ color: 'var(--muted)' }}>Legend</p>
      <div className="space-y-1.5">
        {Object.entries(NODE_COLORS).map(([type, color]) => (
          <div key={type} className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full flex-shrink-0" style={{ background: color }} />
            <span className="text-[10px]" style={{ color: 'var(--text)' }}>{type}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── FraudGraph — main exported component ──────────────────────────────────
export default function FraudGraph({ graphData: propData, loading }) {
  const graphData = propData || MOCK_GRAPH;
  const [selectedNode, setSelectedNode] = useState(null);
  const [highlightedNodes, setHighlightedNodes] = useState(new Set());
  const [filters, setFilters] = useState({ types: [], risks: [] });
  const containerRef = useRef(null);

  const handleReset = useCallback(() => {
    setFilters({ types: [], risks: [] });
    setHighlightedNodes(new Set());
    setSelectedNode(null);
  }, []);

  const handleHighlightCampaign = useCallback((campaignId) => {
    const members = (graphData.edges || [])
      .filter(e => e.target === campaignId || e.source === campaignId)
      .map(e => e.target === campaignId ? e.source : e.target);
    setHighlightedNodes(new Set([campaignId, ...members]));
  }, [graphData]);

  const handleExport = useCallback(() => {
    // Grab the Sigma canvas and download as PNG
    const canvas = containerRef.current?.querySelector('canvas');
    if (!canvas) return;
    const link = document.createElement('a');
    link.download = 'fraud-graph.png';
    link.href = canvas.toDataURL('image/png');
    link.click();
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full" style={{ background: 'var(--surface-2)' }}>
        <div className="flex flex-col items-center gap-3">
          <div className="w-10 h-10 border-2 border-t-transparent rounded-full animate-spin" style={{ borderColor: 'var(--primary)', borderTopColor: 'transparent' }} />
          <p className="text-xs" style={{ color: 'var(--muted)' }}>Building fraud graph…</p>
        </div>
      </div>
    );
  }

  if (!graphData?.nodes?.length) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-3" style={{ background: 'var(--surface-2)' }}>
        <BarChart3 size={40} style={{ color: 'var(--border)' }} />
        <p className="text-sm" style={{ color: 'var(--muted)' }}>No graph data available</p>
      </div>
    );
  }

  return (
    <div className="relative w-full h-full" ref={containerRef}>
      <SigmaContainer
        style={{ width: '100%', height: '100%', background: 'transparent' }}
        settings={{
          renderLabels: false,           // show on hover only
          labelThreshold: 6,
          defaultEdgeColor: 'var(--border)',
          defaultNodeColor: '#6366f1',
          hideEdgesOnMove: true,
          enableEdgeEvents: false,
          zIndex: true,
        }}
      >
        <GraphLoader
          graphData={graphData}
          filters={filters}
          onNodeClick={setSelectedNode}
          highlightedNodes={highlightedNodes}
        />
      </SigmaContainer>

      {/* Overlays */}
      <Controls
        filters={filters}
        setFilters={setFilters}
        onReset={handleReset}
        onExport={handleExport}
        graphData={graphData}
      />
      <StatsOverlay graphData={graphData} />
      <Legend />

      {/* Node detail panel */}
      <NodePanel
        node={selectedNode}
        onClose={() => setSelectedNode(null)}
        onHighlightCampaign={handleHighlightCampaign}
      />
    </div>
  );
}
