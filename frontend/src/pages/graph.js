import dynamic from 'next/dynamic';
import { useState, useEffect } from 'react';
import Layout from '@/components/layout/Layout';
import { Spinner, AlertBanner } from '@/components/ui';
import { getGraphOverview, getAPKGraph } from '@/utils/api';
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
  const [error, setError]         = useState(null);

  useEffect(() => {
    getGraphOverview()
      .then(r => {
        const raw = r.data?.data || r.data;
        setGraphData(normalizeGraphData(raw));
      })
      .catch(() => {
        setError('Showing demo graph — API unavailable');
        setGraphData(MOCK_GRAPH);
      })
      .finally(() => setLoading(false));
  }, []);

  return (
    <Layout theme={theme} switchTheme={switchTheme} themes={themes}>
      <div className="flex flex-col gap-4 h-[calc(100vh-3.5rem-3rem)]">
        {error && (
          <AlertBanner type="warning" onClose={() => setError(null)}>
            {error}
          </AlertBanner>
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
          ) : (
            <FraudGraph graphData={graphData} loading={false} />
          )}
        </div>
      </div>
    </Layout>
  );
}
