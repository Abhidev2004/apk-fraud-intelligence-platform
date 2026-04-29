import { useEffect, useState, useCallback, useRef } from 'react';
import { ShieldAlert, Bell, ChevronRight, Clock, ExternalLink, RefreshCw, Layers } from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/router';

import Layout from '@/components/layout/Layout';
import { Card, RiskBadge, SeverityBadge, Spinner, AlertBanner } from '@/components/ui';
import { listAPKs, listAlerts } from '@/utils/api';

const ALERT_TYPE_LABELS = {
  high_risk_apk:             'High Risk APK',
  certstream_suspicious_domain: 'Certstream',
  campaign_growth:           'Campaign',
  yara_critical:             'YARA',
  brand_impersonation:       'Brand',
};

function timeAgo(iso) {
  const secs = Math.floor((Date.now() - new Date(iso)) / 1000);
  if (secs < 60)  return `${secs}s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

export default function Dashboard({ theme, switchTheme, themes }) {
  const router = useRouter();
  const [apks, setApks] = useState([]);
  const [alerts, setAlerts] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const intervalRef = useRef(null);

  const load = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);
    setError(null);

    try {
      const [apksRes, alertsRes] = await Promise.allSettled([
        listAPKs({ page: 1, page_size: 100 }),
        listAlerts({ page: 1, page_size: 100 }),
      ]);

      if (apksRes.status === 'fulfilled') {
        setApks(apksRes.value.data?.data?.items || []);
      } else {
        throw new Error("Failed to load APKs");
      }

      if (alertsRes.status === 'fulfilled') {
        setAlerts(alertsRes.value.data?.data?.items || []);
      }

      setLastUpdated(new Date());
    } catch (err) {
      console.error(err);
      setError("Unable to connect to intelligence backend.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load();
    intervalRef.current = setInterval(() => load(true), 30000);
    return () => clearInterval(intervalRef.current);
  }, [load]);

  const alertCount = alerts?.length || 0;
  const lastUpdatedText = lastUpdated ? lastUpdated.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';

  return (
    <Layout alertCount={alertCount} theme={theme} switchTheme={switchTheme} themes={themes}>
      {/* Header row */}
      <div className="flex items-center justify-between mb-6 fade-up">
        <div>
          <p className="text-2xl font-bold" style={{ color: 'var(--text)' }}>Overview</p>
          <p className="text-sm mt-0.5" style={{ color: 'var(--muted)' }}>
            Live Ops Center · Threat Intelligence
          </p>
        </div>
        <div className="flex items-center gap-3">
          {lastUpdatedText && !loading && (
            <span className="flex items-center gap-1 text-xs px-2 py-1 rounded-full border border-[var(--border)]" style={{ color: 'var(--success)' }}>
              <span className="w-1.5 h-1.5 rounded-full pulse-dot" style={{ background: 'var(--success)' }} />
              {lastUpdatedText}
            </span>
          )}
          <button
            onClick={() => load(true)}
            disabled={refreshing}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors hover:border-[var(--primary)] hover:text-[var(--primary)]"
            style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}
          >
            <RefreshCw size={13} className={refreshing ? 'animate-spin' : ''} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="mb-5 fade-up">
          <AlertBanner type="warning" onClose={() => setError(null)}>{error}</AlertBanner>
        </div>
      )}

      {/* ── MAIN DASHBOARD LAYOUT ── */}
      <div className="flex flex-col lg:flex-row gap-6">
        
        {/* ── LEFT COLUMN: UPLOADED APKS ── */}
        <div className="flex-1 flex flex-col gap-6 fade-up">
          <Card className="flex-1 flex flex-col overflow-hidden p-0 border-[var(--border-strong)]">
            <div className="flex items-center justify-between p-4 border-b" style={{ borderColor: 'var(--border)' }}>
              <div className="flex items-center gap-2">
                <Layers size={16} style={{ color: 'var(--primary)' }} />
                <h3 className="text-sm font-bold uppercase tracking-wide" style={{ color: 'var(--text)' }}>Uploaded APKs</h3>
                {!loading && (
                  <span className="text-xs px-1.5 py-0.5 rounded-full font-mono ml-1" style={{ background: 'var(--primary-dim)', color: 'var(--primary)' }}>
                    {apks.length}
                  </span>
                )}
              </div>
            </div>
            
            <div className="flex-1 overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--surface-2)' }}>
                    <th className="px-4 py-3 text-[10px] uppercase font-semibold" style={{ color: 'var(--muted)' }}>Application</th>
                    <th className="px-4 py-3 text-[10px] uppercase font-semibold" style={{ color: 'var(--muted)' }}>Risk Level</th>
                    <th className="px-4 py-3 text-[10px] uppercase font-semibold" style={{ color: 'var(--muted)' }}>Upload Time</th>
                    <th className="px-4 py-3 text-[10px] uppercase font-semibold text-right" style={{ color: 'var(--muted)' }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {loading ? (
                    [...Array(8)].map((_, i) => (
                      <tr key={i} className="border-b border-[var(--border)]">
                        <td className="px-4 py-3"><div className="skeleton h-8 w-48 rounded" /></td>
                        <td className="px-4 py-3"><div className="skeleton h-6 w-16 rounded-full" /></td>
                        <td className="px-4 py-3"><div className="skeleton h-4 w-24 rounded" /></td>
                        <td className="px-4 py-3 text-right"><div className="skeleton h-6 w-8 rounded inline-block" /></td>
                      </tr>
                    ))
                  ) : apks.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="px-4 py-8 text-center text-sm" style={{ color: 'var(--muted)' }}>
                        No APKs uploaded yet.
                      </td>
                    </tr>
                  ) : (
                    apks.map((apk) => (
                      <tr 
                        key={apk.sha256} 
                        className="border-b last:border-0 hover:bg-[var(--surface-2)] transition-colors group cursor-pointer" 
                        onClick={() => router.push(`/analyze?sha256=${apk.sha256}`)} 
                        style={{ borderColor: 'var(--border)' }}
                      >
                        <td className="px-4 py-3">
                          <div className="flex flex-col">
                            <span className="text-sm font-semibold" style={{ color: 'var(--text)' }}>{apk.app_name || apk.sha256?.slice(0, 16)}</span>
                            <span className="text-xs font-mono" style={{ color: 'var(--muted)' }}>{apk.package_name || 'unknown.package'}</span>
                          </div>
                        </td>
                        <td className="px-4 py-3">
                          <RiskBadge level={apk.risk_level || 'UNKNOWN'} />
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-1.5 text-xs font-mono" style={{ color: 'var(--muted)' }}>
                            <Clock size={12} />
                            {new Date(apk.created_at).toLocaleString()}
                          </div>
                        </td>
                        <td className="px-4 py-3 text-right">
                          <Link href={`/analyze?sha256=${apk.sha256}`} onClick={(e) => e.stopPropagation()}>
                            <button className="text-xs p-1.5 rounded-md hover:bg-[var(--border)] transition-colors" style={{ color: 'var(--text)' }}>
                              <ChevronRight size={16} />
                            </button>
                          </Link>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </Card>
        </div>

        {/* ── RIGHT COLUMN: LIVE THREAT FEED ── */}
        <div className="w-full lg:w-96 flex-shrink-0 flex flex-col fade-up" style={{ animationDelay: '0.15s' }}>
          <Card className="flex-1 flex flex-col overflow-hidden p-0 border-[var(--border-strong)]" style={{ maxHeight: 'calc(100vh - 120px)' }}>
            <div className="flex items-center justify-between p-4 border-b" style={{ borderColor: 'var(--border)' }}>
              <div className="flex items-center gap-2">
                <div className="w-2 h-2 rounded-full pulse-dot" style={{ background: 'var(--danger)' }} />
                <h3 className="text-sm font-bold uppercase tracking-wide" style={{ color: 'var(--text)' }}>Live Threat Feed</h3>
                {!loading && alerts && (
                  <span className="text-xs px-1.5 py-0.5 rounded-full font-mono ml-1" style={{ background: 'var(--danger-dim)', color: 'var(--danger)' }}>
                    {alerts.length}
                  </span>
                )}
              </div>
              <Link href="/alerts">
                <span className="flex items-center gap-1 text-xs hover:underline cursor-pointer" style={{ color: 'var(--primary)' }}>
                  View all <ChevronRight size={12} />
                </span>
              </Link>
            </div>

            <div className="flex-1 overflow-y-auto p-2 space-y-1">
              {loading ? (
                <div className="p-2 space-y-3">
                  {[...Array(6)].map((_, i) => <div key={i} className="skeleton h-14 rounded-lg" />)}
                </div>
              ) : (
                alerts?.map((alert) => (
                  <div
                    key={alert.id}
                    className="flex flex-col gap-2 p-3 rounded-xl hover:bg-[var(--surface-2)] border border-transparent hover:border-[var(--border)] transition-all cursor-pointer group"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <SeverityBadge severity={alert.severity} className="scale-90 origin-top-left" />
                      <div className="flex items-center gap-1 flex-shrink-0 text-[10px] font-mono" style={{ color: 'var(--muted)' }}>
                        <Clock size={10} />
                        {timeAgo(alert.created_at)}
                      </div>
                    </div>
                    <p className="text-sm font-medium leading-snug line-clamp-2" style={{ color: 'var(--text)' }}>
                      {alert.title || alert.description}
                    </p>
                    <div className="flex items-center justify-between mt-1">
                      <p className="text-xs" style={{ color: 'var(--primary)' }}>
                        {ALERT_TYPE_LABELS[alert.alert_type] || alert.alert_type}
                      </p>
                      <ExternalLink size={12} className="opacity-0 group-hover:opacity-100 transition-opacity" style={{ color: 'var(--text-2)' }} />
                    </div>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      </div>
    </Layout>
  );
}
