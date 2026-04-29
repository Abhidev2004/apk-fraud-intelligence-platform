import { useEffect, useCallback, useRef, useState } from 'react';
import { SigmaContainer, useLoadGraph, useRegisterEvents, useSigma } from '@react-sigma/core';
import '@react-sigma/core/lib/style.css';
import Graph from 'graphology';
import forceAtlas2 from 'graphology-layout-forceatlas2';
import { nodeSize, nodeColor, edgeColor, edgeLabel, MOCK_GRAPH, normalizeGraphData, NODE_TYPES, RISK_LEVELS } from './graphData';
import { NODE_COLORS } from '@/utils/colors';
import NodePanel from './NodePanel';
import {
  RotateCcw, Download, Filter, BarChart3,
  Search, X, Play, Zap,
} from 'lucide-react';
import { simulateCampaign } from '@/utils/api';

// ── Graph loader inner component ──────────────────────────────────────────
function GraphLoader({ graphData, filters, onNodeClick, highlightedNodes }) {
  const loadGraph      = useLoadGraph();
  const registerEvents = useRegisterEvents();
  const sigma          = useSigma();

  const [hoveredNode, setHoveredNode] = useState(null);

  useEffect(() => {
    if (!graphData?.nodes?.length) return;

    const g = new Graph({ multi: false, type: 'directed' });
    const existingG = sigma.getGraph();

    graphData.nodes.forEach(n => {
      const riskFilter = !filters.risks.length || filters.risks.includes(n.risk_level) || !n.risk_level;
      const typeFilter = !filters.types.length || filters.types.includes(n.type);
      if (!riskFilter || !typeFilter) return;

      const isHighlighted = highlightedNodes.size === 0 || highlightedNodes.has(n.id);
      const color = nodeColor(n.type);

      try {
        const existingX = existingG.hasNode(n.id) ? existingG.getNodeAttribute(n.id, 'x') : null;
        const existingY = existingG.hasNode(n.id) ? existingG.getNodeAttribute(n.id, 'y') : null;

        g.addNode(n.id, {
          label:         n.label,
          size:          nodeSize(n.type, n.risk_score),
          color:         isHighlighted ? color : `${color}44`,
          borderColor:   isHighlighted ? color : `${color}22`,
          x:             existingX !== null ? existingX : Math.random() * 100 - 50,
          y:             existingY !== null ? existingY : Math.random() * 100 - 50,
          // Store all attributes for NodePanel
          _type:         n.type,
          _riskScore:    n.risk_score,
          _riskLevel:    n.risk_level,
          _package:      n.package || n.package_name,
          _sha256:       n.sha256,
          _abuseScore:   n.abuse_score,
          _campSize:     n.campaign_size,
          _selfSigned:   n.self_signed,
          _country:      n.country,
          _asn:          n.asn,
          _description:  n.description,
          _isPhishing:   n.is_phishing,
          _subjectCn:    n.subject_cn,
        });
      } catch {}
    });

    graphData.edges.forEach(e => {
      if (!g.hasNode(e.source) || !g.hasNode(e.target)) return;
      try {
        if (!g.hasEdge(e.source, e.target)) {
          g.addEdge(e.source, e.target, {
            label: edgeLabel(e.relationship),
            color: edgeColor(e.relationship),
            size:  ['BELONGS_TO','MEMBER_OF','IMPERSONATES'].includes(e.relationship) ? 2 : 1.2,
          });
        }
      } catch {}
    });

    // ForceAtlas2 layout
    forceAtlas2.assign(g, {
      iterations: 200, // increased slightly for better convergence
      settings: {
        ...forceAtlas2.inferSettings(g),
        gravity: 0.5,
        scalingRatio: 12, // increased to spread out nodes
        strongGravityMode: false,
        adjustSizes: true, // prevents node overlap!
        linLogMode: true, // improves cluster readability
      },
    });

    loadGraph(g);
  }, [graphData, filters, highlightedNodes, loadGraph]);

  useEffect(() => {
    registerEvents({
      enterNode: ({ node }) => setHoveredNode(node),
      leaveNode: () => setHoveredNode(null),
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
            asn:           attr._asn,
            description:   attr._description,
            is_phishing:   attr._isPhishing,
            subject_cn:    attr._subjectCn,
          });
        } catch(e) { console.warn('clickNode error', e); }
      },
      doubleClickStage: () => {
        onNodeClick(null);
        sigma.getCamera().animatedReset();
      },
    });
  }, [registerEvents, sigma, onNodeClick]);

  // Hover highlighting logic
  useEffect(() => {
    sigma.setSetting("nodeReducer", (node, data) => {
      const g = sigma.getGraph();
      const res = { ...data };
      if (
        hoveredNode &&
        hoveredNode !== node &&
        g.hasNode(hoveredNode) &&
        g.hasNode(node) &&
        !g.areNeighbors(hoveredNode, node)
      ) {
        res.label = "";
        res.color = "#47556933"; // strongly dimmed
        res.borderColor = "transparent";
      }
      return res;
    });

    sigma.setSetting("edgeReducer", (edge, data) => {
      const g = sigma.getGraph();
      const res = { ...data };
      if (hoveredNode && g.hasNode(hoveredNode) && g.hasEdge(edge)) {
        if (!g.hasExtremity(edge, hoveredNode)) {
          res.hidden = true; // hide unrelated edges completely
        } else {
          res.size = (res.size || 1) * 1.5; // thicken connected edges
          res.color = "var(--primary)"; // highlight edge color
        }
      }
      return res;
    });
  }, [hoveredNode, sigma]);

  return null;
}

// ── Search bar ────────────────────────────────────────────────────────────
function SearchBar({ graphData, onHighlight, onClear }) {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState([]);
  const [open, setOpen] = useState(false);

  const handleSearch = (q) => {
    setQuery(q);
    if (!q.trim()) { setResults([]); onClear(); return; }
    const lq = q.toLowerCase();
    const matched = (graphData?.nodes || [])
      .filter(n => n.label?.toLowerCase().includes(lq))
      .slice(0, 8);
    setResults(matched);
    setOpen(matched.length > 0);
    if (matched.length > 0) onHighlight(new Set(matched.map(n => n.id)));
  };

  const clear = () => { setQuery(''); setResults([]); setOpen(false); onClear(); };

  return (
    <div className="absolute top-3 left-1/2 z-20" style={{ transform: 'translateX(-50%)', width: 260 }}>
      <div className="relative">
        <Search size={12} className="absolute left-3 top-1/2" style={{ transform: 'translateY(-50%)', color: 'var(--muted)' }} />
        <input
          value={query}
          onChange={e => handleSearch(e.target.value)}
          onFocus={() => results.length && setOpen(true)}
          placeholder="Search nodes…"
          className="w-full pl-8 pr-7 py-1.5 rounded-xl text-xs outline-none glass"
          style={{ border: '1px solid var(--border)', color: 'var(--text)', background: 'var(--surface)' }}
        />
        {query && (
          <button onClick={clear} className="absolute right-2 top-1/2" style={{ transform: 'translateY(-50%)', color: 'var(--muted)' }}>
            <X size={11} />
          </button>
        )}
      </div>
      {open && results.length > 0 && (
        <div className="glass rounded-xl mt-1 shadow-2xl overflow-hidden" style={{ border: '1px solid var(--border)' }}>
          {results.map(n => (
            <button
              key={n.id}
              onClick={() => { setOpen(false); }}
              className="w-full flex items-center gap-2 px-3 py-2 text-left hover:bg-[var(--surface-2)] transition-colors"
            >
              <span className="w-2 h-2 rounded-full flex-shrink-0"
                style={{ background: NODE_COLORS[n.type] || '#6366f1' }} />
              <span className="text-xs truncate" style={{ color: 'var(--text)' }}>{n.label}</span>
              <span className="text-[9px] ml-auto flex-shrink-0" style={{ color: 'var(--muted)' }}>{n.type}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

// ── Controls overlay ──────────────────────────────────────────────────────
function Controls({ filters, setFilters, onReset, onExport, onSimulate, simulating }) {
  const [open, setOpen] = useState(false);

  const toggle = (arr, val) => arr.includes(val) ? arr.filter(x => x !== val) : [...arr, val];

  return (
    <div className="absolute top-3 left-3 z-20 flex flex-col gap-2">
      {/* Filter panel */}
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
              const riskColors = { CRITICAL:'#ef4444', HIGH:'#f59e0b', MEDIUM:'#6366f1', LOW:'#10b981' };
              return (
                <label key={r} className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox"
                    checked={!filters.risks.length || filters.risks.includes(r)}
                    onChange={() => setFilters(f => ({ ...f, risks: toggle(f.risks, r) }))}
                    className="w-3.5 h-3.5 rounded"
                    style={{ accentColor: riskColors[r] }}
                  />
                  <span className="text-xs" style={{ color: riskColors[r] }}>{r}</span>
                </label>
              );
            })}
          </div>

          <button onClick={() => setFilters({ types: [], risks: [] })}
            className="w-full mt-3 py-1.5 rounded-lg text-xs border transition-colors hover:border-[var(--primary)] hover:text-[var(--primary)]"
            style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
            Clear all
          </button>
        </div>
      )}

      {/* Reset layout */}
      <button onClick={onReset}
        className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium glass"
        style={{ color: 'var(--muted)', border: '1px solid var(--border)' }}
        title="Reset view">
        <RotateCcw size={12} /> Reset
      </button>

      {/* Export PNG */}
      <button onClick={onExport}
        className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium glass"
        style={{ color: 'var(--muted)', border: '1px solid var(--border)' }}
        title="Export PNG">
        <Download size={12} /> Export
      </button>

      {/* Simulate live campaign */}
      <button
        onClick={onSimulate}
        disabled={simulating}
        className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium transition-colors"
        style={{
          background: simulating ? 'var(--primary-dim)' : 'var(--primary)',
          color: simulating ? 'var(--primary)' : 'white',
          border: `1px solid var(--primary)`,
          opacity: simulating ? 0.7 : 1,
        }}
        title="Inject a live fraud campaign into Neo4j">
        {simulating ? <Zap size={12} className="animate-pulse" /> : <Play size={12} />}
        {simulating ? 'Injecting…' : 'Simulate'}
      </button>
    </div>
  );
}

// ── Stats overlay ─────────────────────────────────────────────────────────
function StatsOverlay({ graphData }) {
  const nodes = graphData?.nodes || [];
  const edges = graphData?.edges || [];

  const byType = {
    APKs:     nodes.filter(n => n.type === 'APK').length,
    Campaigns:nodes.filter(n => n.type === 'Campaign').length,
    Domains:  nodes.filter(n => n.type === 'Domain').length,
    'High Risk': nodes.filter(n => ['CRITICAL','HIGH'].includes(n.risk_level)).length,
  };

  return (
    <div className="absolute top-3 right-3 z-20 flex gap-2">
      {[
        { label: 'Nodes',    value: nodes.length, color: '#6366f1' },
        { label: 'Edges',    value: edges.length, color: '#38bdf8' },
        { label: 'Campaigns',value: byType.Campaigns, color: '#a855f7' },
        { label: 'High Risk',value: byType['High Risk'], color: '#ef4444' },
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
  const [expanded, setExpanded] = useState(true);

  // Node type entries
  const nodeEntries = Object.entries(NODE_COLORS).filter(([t]) =>
    ['APK','Campaign','Certificate','Domain','IP','Brand','Developer'].includes(t)
  );

  // Edge type entries (key examples)
  const edgeEntries = [
    { label: 'Member Of Campaign', color: '#6366f1' },
    { label: 'Signed By Cert',     color: '#38bdf8' },
    { label: 'Calls C2 Domain',    color: '#10b981' },
    { label: 'Resolves To IP',     color: '#f59e0b' },
    { label: 'Impersonates Brand', color: '#ef4444' },
    { label: 'Developed By TA',    color: '#fb923c' },
  ];

  return (
    <div className="absolute bottom-3 left-3 z-20 glass rounded-2xl overflow-hidden" style={{ border: '1px solid var(--border)', maxWidth: 200 }}>
      <button
        onClick={() => setExpanded(e => !e)}
        className="w-full flex items-center justify-between px-3 py-2 text-[10px] uppercase tracking-wider font-semibold"
        style={{ color: 'var(--muted)' }}
      >
        <span>Legend</span>
        <span style={{ color: 'var(--primary)' }}>{expanded ? '▲' : '▼'}</span>
      </button>

      {expanded && (
        <div className="px-3 pb-3 space-y-3">
          {/* Nodes */}
          <div>
            <p className="text-[9px] uppercase tracking-widest mb-1.5 font-bold" style={{ color: 'var(--muted)' }}>Nodes</p>
            <div className="space-y-1.5">
              {nodeEntries.map(([type, color]) => (
                <div key={type} className="flex items-center gap-2">
                  <span className="w-3 h-3 rounded-full flex-shrink-0" style={{ background: color }} />
                  <span className="text-[10px]" style={{ color: 'var(--text)' }}>{type}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Edges */}
          <div>
            <p className="text-[9px] uppercase tracking-widest mb-1.5 font-bold" style={{ color: 'var(--muted)' }}>Relationships</p>
            <div className="space-y-1.5">
              {edgeEntries.map(({ label, color }) => (
                <div key={label} className="flex items-center gap-2">
                  <span className="h-0.5 w-5 flex-shrink-0 rounded" style={{ background: color }} />
                  <span className="text-[10px]" style={{ color: 'var(--text)' }}>{label}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ── FraudGraph — main exported component ──────────────────────────────────
export default function FraudGraph({ graphData: propData, loading }) {
  const graphData = propData || MOCK_GRAPH;
  const [selectedNode,    setSelectedNode]    = useState(null);
  const [highlightedNodes, setHighlightedNodes] = useState(new Set());
  const [filters,          setFilters]          = useState({ types: [], risks: [] });
  const [simulating,       setSimulating]       = useState(false);
  const [simMsg,           setSimMsg]           = useState(null);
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
    const canvas = containerRef.current?.querySelector('canvas');
    if (!canvas) return;
    const link = document.createElement('a');
    link.download = 'fraud-graph.png';
    link.href = canvas.toDataURL('image/png');
    link.click();
  }, []);

  const handleSimulate = useCallback(async () => {
    setSimulating(true);
    setSimMsg(null);
    try {
      await simulateCampaign();
      setSimMsg('Campaign injecting into Neo4j — graph will update in ~30s');
    } catch {
      setSimMsg('Simulation failed — backend may be offline');
    } finally {
      setTimeout(() => setSimulating(false), 3000);
      setTimeout(() => setSimMsg(null), 8000);
    }
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full" style={{ background: 'var(--surface-2)' }}>
        <div className="flex flex-col items-center gap-3">
          <div className="w-10 h-10 border-2 border-t-transparent rounded-full animate-spin"
            style={{ borderColor: 'var(--primary)', borderTopColor: 'transparent' }} />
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
          renderLabels:       true,
          labelThreshold:     5,        // show labels when node is ≥5px — zoomed-in friendly
          renderEdgeLabels:   false,     // too noisy at overview
          labelFont:          'Inter, system-ui, sans-serif',
          labelSize:          11,
          labelWeight:        '600',
          labelColor:         { color: '#e2e8f0' },
          defaultEdgeColor:   'var(--border)',
          defaultEdgeType:    'arrow',
          defaultNodeColor:   '#6366f1',
          hideEdgesOnMove:    true,
          enableEdgeEvents:   false,
          zIndex:             true,
          minCameraRatio:     0.05,
          maxCameraRatio:     8,
        }}
      >
        <GraphLoader
          graphData={graphData}
          filters={filters}
          onNodeClick={setSelectedNode}
          highlightedNodes={highlightedNodes}
        />
      </SigmaContainer>

      {/* Search */}
      <SearchBar
        graphData={graphData}
        onHighlight={setHighlightedNodes}
        onClear={() => setHighlightedNodes(new Set())}
      />

      {/* Overlays */}
      <Controls
        filters={filters}
        setFilters={setFilters}
        onReset={handleReset}
        onExport={handleExport}
        onSimulate={handleSimulate}
        simulating={simulating}
      />
      <StatsOverlay graphData={graphData} />
      <Legend />

      {/* Simulation feedback */}
      {simMsg && (
        <div
          className="absolute bottom-3 right-3 z-20 glass rounded-xl px-4 py-2.5 text-xs max-w-xs"
          style={{ border: '1px solid var(--primary)', color: 'var(--primary)' }}
        >
          {simMsg}
        </div>
      )}

      {/* Node detail panel */}
      <NodePanel
        node={selectedNode}
        onClose={() => setSelectedNode(null)}
        onHighlightCampaign={handleHighlightCampaign}
      />
    </div>
  );
}
