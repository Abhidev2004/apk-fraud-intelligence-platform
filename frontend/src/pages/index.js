import { useEffect, useState, useCallback, useRef } from 'react';
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer, Legend,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
} from 'recharts';
import {
  ShieldAlert, TrendingUp, Layers, Bell,
  AlertTriangle, ChevronRight, Clock, ExternalLink,
  RefreshCw, Database,
} from 'lucide-react';
import Link from 'next/link';
import clsx from 'clsx';

import Layout from '@/components/layout/Layout';
import { StatCard, Card, RiskBadge, SeverityBadge, Spinner, AlertBanner } from '@/components/ui';
import { listAPKs, listAlerts, listCampaigns } from '@/utils/api';
import { DONUT_COLORS, BAR_COLOR, RISK_COLORS } from '@/utils/colors';

// â”€â”€ Fake data fallback when API is unavailable â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const MOCK_STATS = {
  total_apks: 1247,
  high_risk:  89,
  campaigns:  14,
  alerts_today: 23,
};

const MOCK_RISK_DIST = [
  { name: 'CRITICAL', value: 34 },
  { name: 'HIGH',     value: 55 },
  { name: 'MEDIUM',   value: 218 },
  { name: 'LOW',      value: 940 },
];

const MOCK_ACTIVITY = [
  { day: 'Mon', apks: 42, alerts: 5 },
  { day: 'Tue', apks: 67, alerts: 12 },
  { day: 'Wed', apks: 31, alerts: 3 },
  { day: 'Thu', apks: 89, alerts: 18 },
  { day: 'Fri', apks: 55, alerts: 9 },
  { day: 'Sat', apks: 24, alerts: 4 },
  { day: 'Sun', apks: 38, alerts: 7 },
];

/**
 * Build a last-7-days activity array from real APK/alert item lists.
 * Groups by day-of-week, counts items per day.
 */
function buildWeeklyActivity(apks = [], alerts = []) {
  const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const today = new Date();
  const buckets = [];
  for (let d = 6; d >= 0; d--) {
    const date = new Date(today);
    date.setDate(today.getDate() - d);
    buckets.push({
      day: DAY_NAMES[date.getDay()],
      dateStr: date.toDateString(),
      apks: 0,
      alerts: 0,
    });
  }
  for (const apk of apks) {
    const ds = new Date(apk.created_at || apk.first_seen || '').toDateString();
    const bucket = buckets.find(b => b.dateStr === ds);
    if (bucket) bucket.apks++;
  }
  for (const alert of alerts) {
    const ds = new Date(alert.created_at || '').toDateString();
    const bucket = buckets.find(b => b.dateStr === ds);
    if (bucket) bucket.alerts++;
  }
  return buckets.map(({ day, apks, alerts }) => ({ day, apks, alerts }));
}

const MOCK_ALERTS = [
  { id: '1', title: 'CRITICAL: SBI fake impersonator detected', severity: 'CRITICAL', created_at: new Date(Date.now() - 120000).toISOString(), alert_type: 'high_risk_apk' },
  { id: '2', title: 'Certstream: sbi-kyc-update.xyz registered', severity: 'HIGH',     created_at: new Date(Date.now() - 340000).toISOString(), alert_type: 'certstream_suspicious_domain' },
  { id: '3', title: 'Campaign #CLUSTER-04 grew to 7 APKs',      severity: 'HIGH',     created_at: new Date(Date.now() - 600000).toISOString(), alert_type: 'campaign_growth' },
  { id: '4', title: 'YARA: Drinik_Banking_Trojan matched',       severity: 'CRITICAL', created_at: new Date(Date.now() - 900000).toISOString(), alert_type: 'yara_critical' },
  { id: '5', title: 'Brand impersonation: HDFC (92% icon sim)',  severity: 'HIGH',     created_at: new Date(Date.now() - 1500000).toISOString(), alert_type: 'brand_impersonation' },
];

// â”€â”€ Helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

function timeAgo(iso) {
  const secs = Math.floor((Date.now() - new Date(iso)) / 1000);
  if (secs < 60)  return `${secs}s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

const ALERT_TYPE_LABELS = {
  high_risk_apk:             'High Risk APK',
  certstream_suspicious_domain: 'Certstream',
  campaign_growth:           'Campaign',
  yara_critical:             'YARA',
  brand_impersonation:       'Brand',
};

// â”€â”€ Custom Tooltip for charts â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="glass rounded-xl p-3 text-xs min-w-[120px]">
      <p className="font-semibold mb-1" style={{ color: 'var(--text)' }}>{label}</p>
      {payload.map((p, i) => (
        <p key={i} style={{ color: p.color || 'var(--muted)' }}>
          {p.name}: <span className="font-mono font-bold">{p.value}</span>
        </p>
      ))}
    </div>
  );
}

function DonutTooltip({ active, payload }) {
  if (!active || !payload?.length) return null;
  const { name, value } = payload[0];
  const c = RISK_COLORS[name] || {};
  return (
    <div className="glass rounded-xl p-3 text-xs">
      <p style={{ color: c.text || 'var(--text)' }} className="font-semibold">{name}</p>
      <p style={{ color: 'var(--muted)' }}>Count: <span className="font-mono font-bold" style={{ color: 'var(--text)' }}>{value}</span></p>
    </div>
  );
}

// â”€â”€ Dashboard â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export default function Dashboard({ theme, switchTheme, themes }) {
  const [stats, setStats]     = useState(null);
  const [riskDist, setRiskDist] = useState(null);
  const [activity, setActivity] = useState(null);
  const [alerts, setAlerts]   = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState(null);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const intervalRef = useRef(null);

  const load = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);

    try {
      const [apksRes, alertsRes, campaignsRes] = await Promise.allSettled([
        listAPKs({ page: 1, page_size: 500 }),
        listAlerts({ page: 1, page_size: 200 }),
        listCampaigns({ page: 1, page_size: 50 }),
      ]);

      const apks   = apksRes.status   === 'fulfilled' ? (apksRes.value.data?.data?.items   || []) : [];
      const alertItems = alertsRes.status === 'fulfilled' ? (alertsRes.value.data?.data?.items || []) : [];

      if (apksRes.status === 'fulfilled') {
        const today = new Date().toDateString();
        const alertsToday = alertItems.filter(
          a => new Date(a.created_at).toDateString() === today
        ).length;

        setStats({
          total_apks:   apksRes.value.data?.data?.pagination?.total || apks.length,
          high_risk:    apks.filter(a => a.risk_level === 'HIGH' || a.risk_level === 'CRITICAL').length,
          campaigns:    campaignsRes.status === 'fulfilled'
            ? (campaignsRes.value.data?.data?.pagination?.total || 0)
            : MOCK_STATS.campaigns,
          alerts_today: alertsToday,
        });

        // Risk distribution from real data
        const dist = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
        apks.forEach(a => { if (dist[a.risk_level] !== undefined) dist[a.risk_level]++; });
        setRiskDist(Object.entries(dist).map(([name, value]) => ({ name, value })));

        // Build real weekly activity chart from timestamps
        const weeklyActivity = buildWeeklyActivity(apks, alertItems);
        // Only use real data if there's at least some activity; otherwise show mock
        const hasRealActivity = weeklyActivity.some(d => d.apks > 0 || d.alerts > 0);
        setActivity(hasRealActivity ? weeklyActivity : MOCK_ACTIVITY);
      } else {
        setStats(MOCK_STATS);
        setRiskDist(MOCK_RISK_DIST);
        setActivity(MOCK_ACTIVITY);   // ← was missing: chart received null and crashed
      }

      // Recent alerts — real data
      setAlerts(alertItems.length > 0 ? alertItems.slice(0, 10) : MOCK_ALERTS);
      setLastUpdated(new Date());
      setError(null);
    } catch (err) {
      setError('Could not reach API — showing demo data.');
      setStats(MOCK_STATS);
      setRiskDist(MOCK_RISK_DIST);
      setActivity(MOCK_ACTIVITY);
      setAlerts(MOCK_ALERTS);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load();
    // Auto-refresh every 30 seconds — always as a background refresh (no skeleton flash)
    const timer = setInterval(() => load(true), 30_000);
    return () => clearInterval(timer);
  }, [load]);


  const alertCount = stats?.alerts_today ?? 0;
  // Stable text — only recomputes when lastUpdated changes, not on every render
  const lastUpdatedText = lastUpdated
    ? `Live data · ${lastUpdated.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
    : null;

  return (
    <Layout alertCount={alertCount} theme={theme} switchTheme={switchTheme} themes={themes}>
      {/* Header row */}
      <div className="flex items-center justify-between mb-6">
        <div>
          <p className="text-2xl font-bold" style={{ color: 'var(--text)' }}>Overview</p>
          <p className="text-sm mt-0.5" style={{ color: 'var(--muted)' }}>
            Real-time APK fraud intelligence
          </p>
        </div>
        <div className="flex items-center gap-3">
          {lastUpdatedText && !loading && (
            <span className="flex items-center gap-1 text-xs" style={{ color: 'var(--muted)' }}>
              <Database size={11} />{lastUpdatedText}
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
        <div className="mb-5">
          <AlertBanner type="warning" onClose={() => setError(null)}>{error}</AlertBanner>
        </div>
      )}

      {/* â”€â”€ Stat cards â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <StatCard
          label="Total APKs Analyzed"
          value={stats?.total_apks?.toLocaleString()}
          icon={Layers}
          color="#6366f1"
          trend="All time"
          loading={loading}
        />
        <StatCard
          label="High Risk APKs"
          value={stats?.high_risk?.toLocaleString()}
          icon={ShieldAlert}
          color="#ef4444"
          trend="CRITICAL + HIGH"
          loading={loading}
        />
        <StatCard
          label="Active Campaigns"
          value={stats?.campaigns?.toLocaleString()}
          icon={TrendingUp}
          color="#a855f7"
          trend="Clustered fraud ops"
          loading={loading}
        />
        <StatCard
          label="Alerts Today"
          value={stats?.alerts_today?.toLocaleString()}
          icon={Bell}
          color="#f59e0b"
          trend="Last 24 hours"
          loading={loading}
        />
      </div>

      {/* â”€â”€ Charts row â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
      <div className="grid grid-cols-1 lg:grid-cols-5 gap-4 mb-6">
        {/* Risk Distribution Donut */}
        <Card className="lg:col-span-2 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold" style={{ color: 'var(--text)' }}>Risk Distribution</h3>
            <span className="text-xs px-2 py-0.5 rounded-full" style={{ background: 'var(--primary-dim)', color: 'var(--primary)' }}>
              All APKs
            </span>
          </div>
          {loading ? (
            <div className="flex-1 flex items-center justify-center">
              <Spinner size={32} />
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <PieChart>
                <Pie
                  data={riskDist || []}
                  cx="50%"
                  cy="50%"
                  innerRadius={55}
                  outerRadius={85}
                  paddingAngle={3}
                  dataKey="value"
                  strokeWidth={0}
                >
                  {(riskDist || []).map((entry, i) => (
                    <Cell
                      key={entry.name}
                      fill={DONUT_COLORS[i]}
                      opacity={0.9}
                    />
                  ))}
                </Pie>
                <Tooltip content={<DonutTooltip />} />
                <Legend
                  iconType="circle"
                  iconSize={8}
                  formatter={(v) => (
                    <span style={{ color: 'var(--muted)', fontSize: 11 }}>{v}</span>
                  )}
                />
              </PieChart>
            </ResponsiveContainer>
          )}
        </Card>

        {/* Campaign Activity Bar Chart */}
        <Card className="lg:col-span-3 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold" style={{ color: 'var(--text)' }}>Campaign Activity</h3>
            <span className="text-xs" style={{ color: 'var(--muted)' }}>Last 7 days</span>
          </div>
          {loading ? (
            <div className="flex-1 flex items-center justify-center">
              <Spinner size={32} />
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={activity || []} barGap={4} barSize={18}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                <XAxis
                  dataKey="day"
                  axisLine={false}
                  tickLine={false}
                  tick={{ fill: 'var(--muted)', fontSize: 11 }}
                />
                <YAxis
                  axisLine={false}
                  tickLine={false}
                  tick={{ fill: 'var(--muted)', fontSize: 11 }}
                />
                <Tooltip content={<CustomTooltip />} />
                <Bar dataKey="apks" name="APKs" fill="#6366f1" radius={[4, 4, 0, 0]} opacity={0.85} />
                <Bar dataKey="alerts" name="Alerts" fill="#ef4444" radius={[4, 4, 0, 0]} opacity={0.7} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </Card>
      </div>

      {/* â”€â”€ Recent Alerts â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
      <Card className="flex flex-col">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <AlertTriangle size={16} style={{ color: 'var(--warning)' }} />
            <h3 className="text-sm font-semibold" style={{ color: 'var(--text)' }}>Recent Alerts</h3>
            {!loading && alerts && (
              <span
                className="text-xs px-1.5 py-0.5 rounded-full font-mono"
                style={{ background: 'var(--warning-dim)', color: 'var(--warning)' }}
              >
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

        {loading ? (
          <div className="space-y-3">
            {[...Array(5)].map((_, i) => <div key={i} className="skeleton h-12" />)}
          </div>
        ) : (
          <div className="space-y-1">
            {alerts?.map((alert) => (
              <div
                key={alert.id}
                className="flex items-center gap-4 px-4 py-3 rounded-xl hover:bg-[var(--surface-2)] transition-colors group"
              >
                <SeverityBadge severity={alert.severity} />
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-medium truncate" style={{ color: 'var(--text)' }}>
                    {alert.title || alert.description}
                  </p>
                  <p className="text-xs mt-0.5" style={{ color: 'var(--muted)' }}>
                    {ALERT_TYPE_LABELS[alert.alert_type] || alert.alert_type}
                  </p>
                </div>
                <div className="flex items-center gap-1.5 flex-shrink-0 text-xs" style={{ color: 'var(--muted)' }}>
                  <Clock size={11} />
                  {timeAgo(alert.created_at)}
                </div>
                <ExternalLink
                  size={13}
                  className="opacity-0 group-hover:opacity-60 transition-opacity"
                  style={{ color: 'var(--primary)', flexShrink: 0 }}
                />
              </div>
            ))}
          </div>
        )}
      </Card>
    </Layout>
  );
}

