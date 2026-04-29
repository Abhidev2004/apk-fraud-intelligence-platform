import dynamic from 'next/dynamic';
import { useState, useEffect, useCallback } from 'react';
import { Network, RefreshCw } from 'lucide-react';
import Layout from '@/components/layout/Layout';
import { Spinner } from '@/components/ui';
import { getGraphOverview } from '@/utils/api';
import { normalizeGraphData, MOCK_GRAPH } from '@/components/graph/graphData';

// Sigma.js is browser-only — must disable SSR
const FraudGraph = dynamic(
  () => import('@/components/graph/FraudGraph'),
  { ssr: false, loading: () => (
    <div className="flex items-center justify-center h-full">
      <Spinner size={32} />
    </div>
  )}
);

export default function GraphPage({ theme, switchTheme, themes }) {
  const [graphData, setGraphData] = useState(null);
  const [loading,   setLoading]   = useState(true);
  const [apiDown,   setApiDown]   = useState(false);

  const fetchGraph = useCallback(() => {
    getGraphOverview()
      .then(r => {
        const raw = r.data?.data || r.data;
        const normalized = normalizeGraphData(raw);
        // If API returned 0 nodes, fall back to mock so graph is never empty
        if (!normalized?.nodes?.length) {
          setGraphData(MOCK_GRAPH);
          setApiDown(false);
        } else {
          setGraphData(normalized);
          setApiDown(false);
        }
        setLoading(false);
      })
      .catch(() => {
        // Auto-show demo graph when API is down — no manual toggle needed
        setApiDown(true);
        setGraphData(MOCK_GRAPH);
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    let mounted = true;
    const safeFetch = () => { if (mounted) fetchGraph(); };
    safeFetch();
    // Poll every 5s (was 2.5s — less aggressive)
    const interval = setInterval(safeFetch, 5000);
    return () => { mounted = false; clearInterval(interval); };
  }, [fetchGraph]);

  return (
    <Layout theme={theme} switchTheme={switchTheme} themes={themes}>
      <div className="flex flex-col gap-3 h-[calc(100vh-3.5rem-3rem)]">

        {/* Header row */}
        <div className="flex items-center justify-between flex-shrink-0">
          <div className="flex items-center gap-2">
            <div className="w-8 h-8 rounded-xl flex items-center justify-center" style={{ background: 'var(--primary-dim)' }}>
              <Network size={15} style={{ color: 'var(--primary)' }} />
            </div>
            <div>
              <p className="text-sm font-semibold" style={{ color: 'var(--text)' }}>Fraud Attribution Graph</p>
              <p className="text-xs" style={{ color: 'var(--muted)' }}>
                {apiDown
                  ? 'Showing demo data — Neo4j offline'
                  : graphData
                    ? `${graphData.nodes?.length || 0} nodes · ${graphData.edges?.length || 0} edges`
                    : 'Loading live graph…'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {apiDown && (
              <span className="text-xs px-2.5 py-1 rounded-full"
                style={{ background: 'var(--warning-dim)', color: 'var(--warning)', border: '1px solid rgba(251,191,36,0.2)' }}>
                Demo Mode
              </span>
            )}
            <button
              onClick={() => { setLoading(true); fetchGraph(); }}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors hover:border-[var(--primary)] hover:text-[var(--primary)]"
              style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}
            >
              <RefreshCw size={12} /> Refresh
            </button>
          </div>
        </div>

        {/* Full-height graph canvas */}
        <div className="flex-1 glass-card overflow-hidden relative" style={{ minHeight: 500 }}>
          {loading ? (
            <div className="flex items-center justify-center h-full">
              <div className="flex flex-col items-center gap-3">
                <Spinner size={36} />
                <p className="text-xs" style={{ color: 'var(--muted)' }}>Loading fraud graph…</p>
              </div>
            </div>
          ) : (
            <FraudGraph graphData={graphData} loading={false} />
          )}
        </div>
      </div>
    </Layout>
  );
}
