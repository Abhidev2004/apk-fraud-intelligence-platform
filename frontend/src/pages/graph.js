import dynamic from 'next/dynamic';
import { useState, useEffect, useCallback } from 'react';
import { Eye, EyeOff } from 'lucide-react';
import Layout from '@/components/layout/Layout';
import { Spinner, AlertBanner } from '@/components/ui';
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
  const [loading, setLoading]     = useState(true);
  const [apiDown, setApiDown]     = useState(false);
  const [showDemo, setShowDemo]   = useState(false);

  const fetchGraph = useCallback(() => {
    getGraphOverview()
      .then(r => {
        const raw = r.data?.data || r.data;
        setGraphData(normalizeGraphData(raw));
        setApiDown(false);
        setShowDemo(false); // auto-recover when API comes back
        setLoading(false);
      })
      .catch(() => {
        setApiDown(true);
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    let mounted = true;
    const safeFetch = () => { if (mounted) fetchGraph(); };
    safeFetch();
    const interval = setInterval(safeFetch, 2500);
    return () => { mounted = false; clearInterval(interval); };
  }, [fetchGraph]);

  // Decide what to render in the graph
  const displayData = apiDown && showDemo ? MOCK_GRAPH : graphData;

  return (
    <Layout theme={theme} switchTheme={switchTheme} themes={themes}>
      <div className="flex flex-col gap-4 h-[calc(100vh-3.5rem-3rem)]">

        {/* API-down banner with demo toggle */}
        {apiDown && (
          <div
            className="flex items-center justify-between gap-4 px-4 py-3 rounded-xl text-sm"
            style={{ background: 'var(--warning-dim)', border: '1px solid var(--warning)', color: 'var(--warning)' }}
          >
            <span>⚠ Graph API unavailable — live data cannot be loaded.</span>
            <button
              onClick={() => setShowDemo(v => !v)}
              className="flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-semibold transition-all border"
              style={{
                borderColor: showDemo ? 'var(--warning)' : 'var(--border)',
                background: showDemo ? 'var(--warning)' : 'transparent',
                color: showDemo ? 'var(--bg)' : 'var(--warning)',
              }}
            >
              {showDemo ? <Eye size={12} /> : <EyeOff size={12} />}
              {showDemo ? 'Demo ON' : 'Demo OFF'}
            </button>
          </div>
        )}

        {/* Full-height graph canvas */}
        <div className="flex-1 glass-card overflow-hidden relative" style={{ minHeight: 500 }}>
          {loading ? (
            <div className="flex items-center justify-center h-full">
              <div className="flex flex-col items-center gap-3">
                <Spinner size={36} />
                <p className="text-xs" style={{ color: 'var(--muted)' }}>Loading fraud graph…</p>
              </div>
            </div>
          ) : apiDown && !showDemo ? (
            <div className="flex items-center justify-center h-full flex-col gap-4">
              <EyeOff size={40} style={{ color: 'var(--muted)', opacity: 0.4 }} />
              <p className="text-sm" style={{ color: 'var(--muted)' }}>
                API is offline. Enable the Demo Graph above to preview a sample.
              </p>
            </div>
          ) : (
            <FraudGraph graphData={displayData} loading={false} />
          )}
        </div>
      </div>
    </Layout>
  );
}
