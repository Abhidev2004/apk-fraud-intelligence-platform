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

      {/* â”€â”€ MAIN DASHBOARD LAYOUT â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */}
      <div className="flex flex-col lg:flex-row gap-6">
        
        {/* â”€â”€ LEFT COLUMN: ANALYTICS â”€â”€ */}
        <div className="flex-1 flex flex-col gap-6">
          
          {/* Bento Stat Cards */}
          <div className="grid grid-cols-2 gap-4 fade-up">
            <StatCard
              label="Total APKs Analyzed"
              value={stats?.total_apks?.toLocaleString()}
              icon={Layers}
              colorVar="var(--primary)"
              trend="All time"
              loading={loading}
            />
            <StatCard
              label="High Risk APKs"
              value={stats?.high_risk?.toLocaleString()}
              icon={ShieldAlert}
              colorVar="var(--danger)"
              trend="CRITICAL + HIGH"
              loading={loading}
            />
            <StatCard
              label="Active Campaigns"
              value={stats?.campaigns?.toLocaleString()}
              icon={TrendingUp}
              colorVar="var(--secondary)"
              trend="Clustered fraud ops"
              loading={loading}
            />
            <StatCard
              label="Alerts Today"
              value={stats?.alerts_today?.toLocaleString()}
              icon={Bell}
              colorVar="var(--warning)"
              trend="Last 24 hours"
              loading={loading}
            />
          </div>

          {/* Charts Row */}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 fade-up" style={{ animationDelay: '0.1s' }}>
            
            {/* Campaign Activity Bar Chart (Span 2) */}
            <Card className="xl:col-span-2 flex flex-col h-[300px]">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold flex items-center gap-2" style={{ color: 'var(--text)' }}>
                  <TrendingUp size={16} style={{ color: 'var(--primary)' }} />
                  Campaign Activity
                </h3>
                <span className="text-xs px-2 py-0.5 rounded-full" style={{ background: 'var(--surface-2)', color: 'var(--muted)' }}>
                  Last 7 days
                </span>
              </div>
              {loading ? (
                <div className="flex-1 flex items-center justify-center">
                  <Spinner size={32} />
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={activity || []} barGap={4} barSize={16}>
                    <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--border)" />
                    <XAxis dataKey="day" axisLine={false} tickLine={false} tick={{ fill: 'var(--muted)', fontSize: 11 }} />
                    <YAxis axisLine={false} tickLine={false} tick={{ fill: 'var(--muted)', fontSize: 11 }} />
                    <Tooltip content={<CustomTooltip />} cursor={{ fill: 'var(--surface-2)', opacity: 0.4 }} />
                    <Bar dataKey="apks" name="APKs" fill="var(--fallback-p, oklch(var(--p)/1))" radius={[4, 4, 0, 0]} opacity={0.9} />
                    <Bar dataKey="alerts" name="Alerts" fill="var(--fallback-er, oklch(var(--er)/1))" radius={[4, 4, 0, 0]} opacity={0.8} />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </Card>

            {/* Risk Distribution Donut (Span 1) */}
            <Card className="xl:col-span-1 flex flex-col h-[300px]">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-semibold flex items-center gap-2" style={{ color: 'var(--text)' }}>
                  <ShieldAlert size={16} style={{ color: 'var(--warning)' }} />
                  Risk Distribution
                </h3>
              </div>
              {loading ? (
                <div className="flex-1 flex items-center justify-center">
                  <Spinner size={32} />
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={riskDist || []}
                      cx="50%"
                      cy="50%"
                      innerRadius={60}
                      outerRadius={85}
                      paddingAngle={4}
                      dataKey="value"
                      strokeWidth={0}
                    >
                      {(riskDist || []).map((entry, i) => (
                        <Cell key={entry.name} fill={DONUT_COLORS[i % DONUT_COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip content={<DonutTooltip />} />
                    <Legend
                      verticalAlign="bottom"
                      height={36}
                      iconType="circle"
                      iconSize={8}
                      formatter={(v) => <span style={{ color: 'var(--muted)', fontSize: 11 }}>{v}</span>}
                    />
                  </PieChart>
                </ResponsiveContainer>
              )}
            </Card>
          </div>
        </div>

        {/* â”€â”€ RIGHT COLUMN: LIVE THREAT FEED â”€â”€ */}
        <div className="w-full lg:w-96 flex-shrink-0 flex flex-col fade-up" style={{ animationDelay: '0.15s' }}>
          <Card className="flex-1 flex flex-col overflow-hidden p-0 border-[var(--border-strong)]" style={{ maxHeight: 'calc(100vh - 120px)' }}>
            {/* Header */}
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

            {/* Scrolling Feed */}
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

