import { useState, useEffect, useRef, useCallback } from 'react';
import {
  ShieldAlert, TrendingUp, Globe, FileKey, Tag,
  Network, CheckCheck, Bell, RefreshCw, Wifi, WifiOff,
  ChevronRight, Filter
} from 'lucide-react';
import Link from 'next/link';
import Layout from '@/components/layout/Layout';
import { useWebSocket } from '@/hooks/useWebSocket';
import { listAlerts, ackAlert } from '@/utils/api';

// ── Alert type config ─────────────────────────────────────────────────────
const ALERT_TYPES = {
  high_risk_apk:                { icon: ShieldAlert, label: 'High Risk APK',    color: '#ef4444' },
  new_campaign:                 { icon: TrendingUp,  label: 'New Campaign',     color: '#a855f7' },
  campaign_growth:              { icon: Network,     label: 'Campaign Growth',  color: '#6366f1' },
  certstream_suspicious_domain: { icon: Globe,       label: 'Suspicious Domain',color: '#38bdf8' },
  brand_impersonation:          { icon: Tag,         label: 'Brand Impersonation',color: '#f59e0b' },
  cert_reuse:                   { icon: FileKey,     label: 'Cert Reuse',       color: '#10b981' },
  yara_critical:                { icon: ShieldAlert, label: 'YARA Match',       color: '#ef4444' },
};

const SEV_COLORS = {
  CRITICAL: { bg: 'rgba(239,68,68,0.12)',   text: '#ef4444', dot: '#ef4444' },
  HIGH:     { bg: 'rgba(245,158,11,0.12)',  text: '#f59e0b', dot: '#f59e0b' },
  MEDIUM:   { bg: 'rgba(99,102,241,0.12)',  text: '#6366f1', dot: '#6366f1' },
  LOW:      { bg: 'rgba(16,185,129,0.12)',  text: '#10b981', dot: '#10b981' },
  INFO:     { bg: 'rgba(56,189,248,0.12)',  text: '#38bdf8', dot: '#38bdf8' },
};

const MOCK_ALERTS = [
  { id:'1', severity:'CRITICAL', alert_type:'high_risk_apk',   title:'SBI Mobile Banking — risk score 92',           description:'APK matches Drinik_Banking_Trojan YARA rule. SMS interception + overlay attack detected.',            sha256:'abc123', acknowledged:false, created_at: new Date(Date.now()-2*60000).toISOString() },
  { id:'2', severity:'HIGH',     alert_type:'certstream_suspicious_domain', title:'sbi-kyc-update.xyz registered 4h ago', description:'Domain registered via Let\'s Encrypt hours after SBI phishing campaign spike. Age: 6h.', domain:'sbi-kyc-update.xyz', acknowledged:false, created_at: new Date(Date.now()-8*60000).toISOString() },
  { id:'3', severity:'HIGH',     alert_type:'campaign_growth', title:'CLUSTER-001 expanded: 7 → 12 APKs',             description:'5 new APKs added in last 3h. Shared cert CN=Unknown-CA. Targeting SBI, HDFC, ICICI.',              campaign_id:1, acknowledged:false, created_at: new Date(Date.now()-18*60000).toISOString() },
  { id:'4', severity:'CRITICAL', alert_type:'yara_critical',   title:'YARA: Drinik_Banking_Trojan matched',            description:'File com.hdfc.overlay.apk matches YARA rule Drinik_Banking_Trojan (confidence: 100%).',            sha256:'def456', acknowledged:false, created_at: new Date(Date.now()-31*60000).toISOString() },
  { id:'5', severity:'HIGH',     alert_type:'brand_impersonation', title:'Brand impersonation: HDFC Bank (94%)',       description:'Icon similarity 0.94 against HDFC official icon. Package name mimics legitimate com.hdfcbank.MobileBanking.', sha256:'ghi789', acknowledged:false, created_at: new Date(Date.now()-47*60000).toISOString() },
  { id:'6', severity:'MEDIUM',   alert_type:'new_campaign',    title:'New campaign CLUSTER-006 formed',                description:'3 APKs clustered. Shared C2 domain paytm-secure.xyz. TLSH similarity > 85%.',                      campaign_id:6, acknowledged:true,  created_at: new Date(Date.now()-2*3600000).toISOString() },
  { id:'7', severity:'HIGH',     alert_type:'certstream_suspicious_domain', title:'hdfc-login-portal.top registered', description:'Newly registered domain matching HDFC brand keywords. Suspicious TLD + Let\'s Encrypt cert.',     domain:'hdfc-login-portal.top', acknowledged:true, created_at: new Date(Date.now()-4*3600000).toISOString() },
  { id:'8', severity:'MEDIUM',   alert_type:'cert_reuse',      title:'Certificate reused across 4 APKs',              description:'Certificate CN=Dev-Corp-2026 found in 4 different APKs from different campaigns.',               acknowledged:true,  created_at: new Date(Date.now()-6*3600000).toISOString() },
];

// ── Relative time ─────────────────────────────────────────────────────────
function relTime(iso) {
  const s = Math.floor((Date.now() - new Date(iso)) / 1000);
  if (s < 60)   return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s/60)}m ago`;
  if (s < 86400)return `${Math.floor(s/3600)}h ago`;
  return new Date(iso).toLocaleDateString('en-GB', { day:'numeric', month:'short' });
}

// ── Single alert row ──────────────────────────────────────────────────────
function AlertRow({ alert, onAck }) {
  const sev   = SEV_COLORS[alert.severity] || SEV_COLORS.INFO;
  const type  = ALERT_TYPES[alert.alert_type] || { icon: Bell, label: alert.alert_type, color: '#64748b' };
  const Icon  = type.icon;
  const href  = alert.sha256       ? `/analyze/${alert.sha256}`
              : alert.campaign_id  ? `/campaigns/${alert.campaign_id}`
              : alert.domain       ? `/alerts/${alert.id}`
              : null;

  return (
    <div
      className="grid items-start gap-4 px-5 py-4 border-b transition-colors hover:bg-[var(--surface-2)]"
      style={{
        borderColor: 'var(--border)',
        gridTemplateColumns: '4px 36px 1fr auto',
        opacity: alert.acknowledged ? 0.55 : 1,
      }}
    >
      {/* Severity indicator strip */}
      <div className="self-stretch rounded-full" style={{ background: sev.dot }} />

      {/* Type icon */}
      <div className="w-9 h-9 rounded-lg flex items-center justify-center flex-shrink-0 mt-0.5"
        style={{ background: `${type.color}18` }}>
        <Icon size={15} style={{ color: type.color }} strokeWidth={2} />
      </div>

      {/* Content */}
      <div className="min-w-0">
        <div className="flex items-center gap-2 mb-0.5 flex-wrap">
          <span className="text-xs font-semibold px-1.5 py-0.5 rounded"
            style={{ background: sev.bg, color: sev.text }}>
            {alert.severity}
          </span>
          <span className="text-xs" style={{ color: 'var(--muted)' }}>{type.label}</span>
          <span className="text-xs" style={{ color: 'var(--muted)' }}>·</span>
          <span className="text-xs tabular-nums" style={{ color: 'var(--muted)' }}>{relTime(alert.created_at)}</span>
        </div>
        <p className="text-sm font-medium leading-snug" style={{ color: 'var(--text)' }}>{alert.title}</p>
        <p className="text-xs mt-1 leading-relaxed line-clamp-2" style={{ color: 'var(--muted)' }}>{alert.description}</p>
      </div>

      {/* Actions */}
      <div className="flex flex-col items-end gap-2 flex-shrink-0">
        {href && (
          <Link href={href}>
            <span className="flex items-center gap-1 text-xs font-medium transition-colors hover:text-[var(--primary)] cursor-pointer"
              style={{ color: 'var(--muted)' }}>
              Details <ChevronRight size={11} />
            </span>
          </Link>
        )}
        {!alert.acknowledged && (
          <button
            onClick={() => onAck(alert.id)}
            className="flex items-center gap-1 text-xs px-2 py-1 rounded-md border transition-all hover:border-[var(--success)] hover:text-[var(--success)]"
            style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}
          >
            <CheckCheck size={11} /> Ack
          </button>
        )}
      </div>
    </div>
  );
}

// ── Severity filter tab ───────────────────────────────────────────────────
const FILTERS = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'INFO'];

export default function AlertsPage({ theme, switchTheme, themes }) {
  const [alerts, setAlerts]       = useState(MOCK_ALERTS);
  const [filter, setFilter]       = useState('ALL');
  const [unackOnly, setUnackOnly] = useState(false);
  const [loading, setLoading]     = useState(false);
  const [wsStatus, setWsStatus]   = useState('disconnected');
  const [newCount, setNewCount]   = useState(0);
  const refreshTimer = useRef(null);

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const res = await listAlerts({ page: 1, page_size: 50 });
      const items = res.data?.data?.items;
      if (items?.length) setAlerts(items);
    } catch { /* keep mock */ }
    finally { if (!silent) setLoading(false); }
  }, []);

  // Initial load + 30s auto-refresh
  useEffect(() => {
    load();
    refreshTimer.current = setInterval(() => load(true), 30000);
    return () => clearInterval(refreshTimer.current);
  }, [load]);

  // WebSocket live alerts
  useWebSocket('/ws/alerts', useCallback((data) => {
    if (data?.type === 'new_alert') {
      setAlerts(prev => [data.alert, ...prev]);
      setNewCount(n => n + 1);
    }
  }, []), true);

  const handleAck = async (id) => {
    setAlerts(prev => prev.map(a => a.id === id ? { ...a, acknowledged: true } : a));
    try { await ackAlert(id); } catch {}
  };

  const filtered = alerts.filter(a => {
    if (unackOnly && a.acknowledged) return false;
    if (filter !== 'ALL' && a.severity !== filter) return false;
    return true;
  });

  const unreadCount = alerts.filter(a => !a.acknowledged).length;

  const countBySev = (sev) => alerts.filter(a => a.severity === sev && !a.acknowledged).length;

  return (
    <Layout theme={theme} switchTheme={switchTheme} themes={themes} alertCount={unreadCount}>
      <div className="max-w-4xl mx-auto space-y-4">

        {/* Page header */}
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <h2 className="text-base font-semibold" style={{ color: 'var(--text)' }}>Alert Feed</h2>
            {unreadCount > 0 && (
              <span className="px-2 py-0.5 rounded-full text-xs font-bold"
                style={{ background: 'var(--danger-dim)', color: 'var(--danger)' }}>
                {unreadCount} unread
              </span>
            )}
            {newCount > 0 && (
              <span className="px-2 py-0.5 rounded-full text-xs font-medium pulse-dot"
                style={{ background: 'var(--primary-dim)', color: 'var(--primary)' }}>
                +{newCount} new
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            {/* WS status */}
            <span className="flex items-center gap-1.5 text-xs" style={{ color: 'var(--muted)' }}>
              {wsStatus === 'connected'
                ? <Wifi size={12} style={{ color: 'var(--success)' }} />
                : <WifiOff size={12} />}
              {wsStatus}
            </span>
            <button onClick={() => load()}
              className="w-7 h-7 rounded-lg flex items-center justify-center hover:bg-[var(--surface-2)] transition-colors"
              style={{ color: 'var(--muted)' }}>
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
            </button>
          </div>
        </div>

        {/* Severity summary strip */}
        <div className="grid grid-cols-4 gap-3">
          {[
            { sev:'CRITICAL', color:'#ef4444' },
            { sev:'HIGH',     color:'#f59e0b' },
            { sev:'MEDIUM',   color:'#6366f1' },
            { sev:'INFO',     color:'#38bdf8' },
          ].map(({ sev, color }) => (
            <button key={sev} onClick={() => setFilter(f => f === sev ? 'ALL' : sev)}
              className="flex items-center justify-between px-4 py-3 rounded-xl border text-left transition-all hover:scale-[1.01]"
              style={{
                background: filter === sev ? `${color}15` : 'var(--glass-bg)',
                backdropFilter: 'blur(20px)',
                border: `1px solid ${filter === sev ? color+'55' : 'var(--glass-border)'}`,
              }}>
              <div>
                <p className="text-xl font-bold font-mono tabular-nums" style={{ color }}>{countBySev(sev)}</p>
                <p className="text-[11px] font-medium mt-0.5" style={{ color: 'var(--muted)' }}>{sev}</p>
              </div>
              <div className="w-2 h-2 rounded-full" style={{ background: color, opacity: filter === sev ? 1 : 0.4 }} />
            </button>
          ))}
        </div>

        {/* Filter bar */}
        <div className="flex items-center justify-between flex-wrap gap-3">
          <div className="flex items-center gap-1 p-1 rounded-lg" style={{ background: 'var(--surface-2)' }}>
            {FILTERS.map(f => (
              <button key={f} onClick={() => setFilter(f)}
                className="px-3 py-1.5 rounded-md text-xs font-medium transition-all"
                style={{
                  background: filter === f ? 'var(--glass-bg)' : 'transparent',
                  color: filter === f ? 'var(--text)' : 'var(--muted)',
                  boxShadow: filter === f ? '0 1px 3px rgba(0,0,0,0.2)' : 'none',
                }}>
                {f}
              </button>
            ))}
          </div>
          <label className="flex items-center gap-2 cursor-pointer select-none">
            <div
              className="relative w-8 h-4 rounded-full transition-colors"
              style={{ background: unackOnly ? 'var(--primary)' : 'var(--border)' }}
              onClick={() => setUnackOnly(v => !v)}
            >
              <div className="absolute top-0.5 w-3 h-3 rounded-full bg-white transition-all"
                style={{ left: unackOnly ? '17px' : '2px' }} />
            </div>
            <span className="text-xs" style={{ color: 'var(--muted)' }}>Unacknowledged only</span>
          </label>
        </div>

        {/* Alert list */}
        <div className="rounded-2xl overflow-hidden" style={{ background: 'var(--glass-bg)', backdropFilter: 'blur(20px)', border: '1px solid var(--glass-border)' }}>
          {loading && filtered.length === 0 ? (
            <div className="flex items-center justify-center py-16 gap-2" style={{ color: 'var(--muted)' }}>
              <RefreshCw size={14} className="animate-spin" />
              <span className="text-sm">Loading alerts…</span>
            </div>
          ) : filtered.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-16 gap-2">
              <CheckCheck size={28} style={{ color: 'var(--border)' }} />
              <p className="text-sm" style={{ color: 'var(--muted)' }}>No alerts match the current filter.</p>
            </div>
          ) : (
            filtered.map((alert, i) => (
              <AlertRow key={alert.id || i} alert={alert} onAck={handleAck} />
            ))
          )}
        </div>

        <p className="text-xs text-center" style={{ color: 'var(--muted)' }}>
          Auto-refreshes every 30 seconds · {filtered.length} of {alerts.length} alerts shown
        </p>
      </div>
    </Layout>
  );
}
