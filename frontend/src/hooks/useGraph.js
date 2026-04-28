import { useState, useCallback, useEffect } from 'react';
import { getGraphOverview, getAPKGraph } from '@/utils/api';

export function useGraph(sha256 = null) {
  const [nodes, setNodes] = useState([]);
  const [edges, setEdges] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [stats, setStats] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = sha256
        ? await getAPKGraph(sha256)
        : await getGraphOverview();
      const d = res.data?.data || res.data;
      setNodes(d.nodes || []);
      setEdges(d.edges || []);
      setStats(d.stats || null);
    } catch (err) {
      setError(err.message);
      // Fallback mock data for preview
      setNodes([
        { id: 'apk1', type: 'APK',    label: 'SBI Fake v1',    risk: 'CRITICAL' },
        { id: 'apk2', type: 'APK',    label: 'HDFC Clone',     risk: 'HIGH'     },
        { id: 'dom1', type: 'Domain', label: 'sbi-kyc.xyz',    risk: 'HIGH'     },
        { id: 'ip1',  type: 'IP',     label: '45.142.212.10',  risk: 'HIGH'     },
        { id: 'cert1',type: 'Certificate', label: 'CN=unknown-ca', risk: 'MEDIUM' },
      ]);
      setEdges([
        { from: 'apk1', to: 'dom1', label: 'CALLS' },
        { from: 'apk2', to: 'dom1', label: 'CALLS' },
        { from: 'dom1', to: 'ip1',  label: 'RESOLVES_TO' },
        { from: 'apk1', to: 'cert1',label: 'SIGNED_WITH' },
        { from: 'apk2', to: 'cert1',label: 'SIGNED_WITH' },
      ]);
    } finally {
      setLoading(false);
    }
  }, [sha256]);

  useEffect(() => { load(); }, [load]);

  return { nodes, edges, stats, loading, error, reload: load };
}
