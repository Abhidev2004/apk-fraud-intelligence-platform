import { useState, useEffect, useCallback } from 'react';
import {
  TrendingUp, Calendar, Layers, Network, Download,
  X, ChevronRight, AlertTriangle, Activity, Globe,
  FileKey, Tag, Shield, Clock, ExternalLink, CheckCheck
} from 'lucide-react';
import Link from 'next/link';
import {
  ResponsiveContainer, AreaChart, Area, Tooltip
} from 'recharts';
import Layout from '@/components/layout/Layout';
import { RiskBadge } from '@/components/ui';
import { listCampaigns } from '@/utils/api';

// ── Mock data ─────────────────────────────────────────────────────────────
const MOCK_CAMPAIGNS = [
  {
    id: 1, label: 'CLUSTER-001', status: 'ACTIVE',
    apk_count: 12, targeted_brands: ['SBI', 'HDFC', 'ICICI'],
    first_seen: '2026-03-10', last_seen: '2026-04-28',
    similarity_score: 0.91,
    cluster_reason: 'Shared signing certificate (CN=Unknown-CA) and C2 domain sbi-kyc-update.xyz across all 12 APKs. High TLSH code similarity (avg 91%).',
    sparkline: [1,1,2,2,3,3,4,5,5,6,7,8,10,11,12].map((v,i)=>({d:i,v})),
    apks: [
      { sha256:'abc001', app_name:'SBI Fake v1', risk_score:92, risk_level:'CRITICAL', package:'com.sbi.fake' },
      { sha256:'abc002', app_name:'SBI Fake v2', risk_score:88, risk_level:'CRITICAL', package:'com.sbi.fake2' },
      { sha256:'abc003', app_name:'HDFC Overlay', risk_score:81, risk_level:'CRITICAL', package:'com.hdfc.overlay' },
      { sha256:'abc004', app_name:'NetBanking Clone', risk_score:74, risk_level:'HIGH', package:'net.banking.clone' },
    ],
    domains: ['sbi-kyc-update.xyz','secure-banking-in.top','185.220.101.42'],
    certificates: ['CN=Unknown-CA (self-signed)'],
    ips: ['185.220.101.42','45.142.212.10'],
    llm_summary: 'This campaign consists of 12 APKs sharing a self-signed certificate and two C2 domains. The threat actor targets SBI, HDFC, and ICICI customers using overlay attacks and SMS interception. Infrastructure was stood up in early March 2026 and the campaign remains active.',
  },
  {
    id: 2, label: 'CLUSTER-002', status: 'ACTIVE',
    apk_count: 7, targeted_brands: ['Paytm', 'GPay'],
    first_seen: '2026-04-10', last_seen: '2026-04-28',
    similarity_score: 0.87,
    cluster_reason: 'Shared developer certificate (CN=Dev-Corp-2026) and C2 infrastructure paytm-secure.xyz. Code similarity avg 87%.',
    sparkline: [1,1,2,3,4,4,5,6,7].map((v,i)=>({d:i,v})),
    apks: [
      { sha256:'def001', app_name:'Paytm Clone', risk_score:71, risk_level:'HIGH', package:'com.paytm.fake' },
      { sha256:'def002', app_name:'GPay Fake',   risk_score:66, risk_level:'HIGH', package:'com.gpay.fake' },
      { sha256:'def003', app_name:'UPI Logger',  risk_score:68, risk_level:'HIGH', package:'com.upi.logger' },
    ],
    domains: ['paytm-secure.xyz','upi-portal.top'],
    certificates: ['CN=Dev-Corp-2026 (self-signed)'],
    ips: ['45.142.212.10'],
    llm_summary: 'A newer campaign targeting UPI payment apps. The actor reuses infrastructure from CLUSTER-001 (shared IP 45.142.212.10) suggesting possible same threat actor. Focus is credential theft from Paytm and Google Pay users.',
  },
  {
    id: 3, label: 'CLUSTER-003', status: 'DORMANT',
    apk_count: 4, targeted_brands: ['ICICI'],
    first_seen: '2026-02-01', last_seen: '2026-03-05',
    similarity_score: 0.83,
    cluster_reason: 'Shared TLSH hash cluster, all targeting ICICI brand. Last APK submission was 54 days ago — likely dormant.',
    sparkline: [1,2,3,4,4,4,4,4].map((v,i)=>({d:i,v})),
    apks: [
      { sha256:'ghi001', app_name:'ICICI Fake',   risk_score:61, risk_level:'HIGH', package:'com.icici.fake' },
      { sha256:'ghi002', app_name:'iMobile Clone', risk_score:58, risk_level:'HIGH', package:'com.icici.imobile.clone' },
    ],
    domains: ['icici-secure.online'],
    certificates: ['CN=icici-fake (self-signed)'],
    ips: ['91.108.56.12'],
    llm_summary: 'Dormant campaign targeting ICICI Bank customers. Four APKs were submitted over a 33-day period before activity ceased. Infrastructure remains registered but C2 no longer responds.',
  },
  {
    id: 4, label: 'CLUSTER-004', status: 'DISRUPTED',
    apk_count: 23, targeted_brands: ['SBI', 'Aadhaar', 'UIDAI'],
    first_seen: '2026-01-15', last_seen: '2026-03-20',
    similarity_score: 0.89,
    cluster_reason: 'Largest campaign detected. 23 APKs sharing 3 certificates. C2 domains seized by CERT-In on 2026-03-20.',
    sparkline: [1,2,3,5,7,9,11,14,17,20,22,23,23,23,23].map((v,i)=>({d:i,v})),
    apks: [{ sha256:'jkl001', app_name:'SBI KYC Update', risk_score:95, risk_level:'CRITICAL', package:'com.sbi.kyc.fake' }],
    domains: ['uidai-verify.in','sbi-kyc.online','aadhaar-link.net'],
    certificates: ['CN=uidai-fake','CN=sbi-kyc-fake','CN=aadhaar-fake'],
    ips: ['193.32.162.41'],
    llm_summary: 'This campaign was the largest observed, targeting SBI customers with fake Aadhaar/KYC verification APKs. CERT-In coordinated domain seizure on 2026-03-20 following threat intelligence sharing. Campaign is now disrupted.',
  },
];

// ── Status badge ──────────────────────────────────────────────────────────
const STATUS_CFG = {
  ACTIVE:    { color: '#ef4444', bg: 'rgba(239,68,68,0.12)',  pulse: true  },
  DORMANT:   { color: '#64748b', bg: 'rgba(100,116,139,0.12)', pulse: false },
  DISRUPTED: { color: '#10b981', bg: 'rgba(16,185,129,0.12)', pulse: false },
};

function StatusBadge({ status }) {
  const cfg = STATUS_CFG[status] || STATUS_CFG.DORMANT;
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-semibold px-2 py-1 rounded-md"
      style={{ background: cfg.bg, color: cfg.color }}>
      <span className={`w-1.5 h-1.5 rounded-full ${cfg.pulse ? 'pulse-dot' : ''}`}
        style={{ background: cfg.color }} />
      {status}
    </span>
  );
}

// ── Mini sparkline ────────────────────────────────────────────────────────
function Sparkline({ data, color = '#6366f1' }) {
  return (
    <ResponsiveContainer width="100%" height={44}>
      <AreaChart data={data} margin={{ top: 4, right: 0, bottom: 0, left: 0 }}>
        <defs>
          <linearGradient id={`spark-${color.replace('#','')}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity={0.3} />
            <stop offset="100%" stopColor={color} stopOpacity={0} />
          </linearGradient>
        </defs>
        <Area type="monotone" dataKey="v" stroke={color} strokeWidth={1.5}
          fill={`url(#spark-${color.replace('#','')})`} dot={false} />
        <Tooltip
          content={({ active, payload }) =>
            active && payload?.[0] ? (
              <div className="text-xs px-2 py-1 rounded-lg glass" style={{ color: 'var(--text)' }}>
                {payload[0].value} APKs
              </div>
            ) : null
          }
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}

// ── Campaign card ─────────────────────────────────────────────────────────
function CampaignCard({ campaign, onClick }) {
  const cfg  = STATUS_CFG[campaign.status] || STATUS_CFG.DORMANT;
  const days = Math.ceil((new Date(campaign.last_seen) - new Date(campaign.first_seen)) / 86400000);

  return (
    <div
      className="glass-card p-5 cursor-pointer flex flex-col gap-4"
      style={{ border: `1px solid ${cfg.color}28` }}
      onClick={() => onClick(campaign)}
    >
      {/* Header */}
      <div className="flex items-start justify-between gap-2">
        <div>
          <p className="text-sm font-bold font-mono tracking-wide" style={{ color: 'var(--text)' }}>
            {campaign.label}
          </p>
          <div className="flex items-center gap-2 mt-1.5">
            <StatusBadge status={campaign.status} />
            <span className="text-xs tabular-nums" style={{ color: 'var(--muted)' }}>
              {Math.round(campaign.similarity_score * 100)}% sim
            </span>
          </div>
        </div>
        <ChevronRight size={16} style={{ color: 'var(--muted)', marginTop: 3, flexShrink: 0 }} />
      </div>

      {/* Stats row */}
      <div className="grid grid-cols-3 gap-3">
        {[
          { icon: Layers,   value: campaign.apk_count, label: 'APKs'  },
          { icon: Calendar, value: days,               label: 'days'  },
          { icon: Tag,      value: campaign.targeted_brands.length, label: 'brands' },
        ].map(({ icon: Icon, value, label }) => (
          <div key={label} className="flex flex-col items-center py-2 rounded-lg"
            style={{ background: 'var(--surface-2)' }}>
            <Icon size={12} style={{ color: 'var(--muted)', marginBottom: 4 }} strokeWidth={1.5} />
            <p className="text-base font-bold font-mono leading-none" style={{ color: 'var(--text)' }}>{value}</p>
            <p className="text-[10px] mt-0.5" style={{ color: 'var(--muted)' }}>{label}</p>
          </div>
        ))}
      </div>

      {/* Target brands */}
      <div className="flex items-center gap-1.5 flex-wrap">
        {campaign.targeted_brands.map(b => (
          <span key={b} className="text-[10px] px-2 py-0.5 rounded font-medium"
            style={{ background: 'rgba(245,158,11,0.12)', color: '#f59e0b', border: '1px solid rgba(245,158,11,0.2)' }}>
            {b}
          </span>
        ))}
      </div>

      {/* Sparkline */}
      <div>
        <p className="text-[10px] mb-1.5 font-medium" style={{ color: 'var(--muted)' }}>APK growth</p>
        <Sparkline data={campaign.sparkline} color={cfg.color} />
      </div>

      {/* Reason snippet */}
      <p className="text-xs leading-relaxed line-clamp-2" style={{ color: 'var(--muted)' }}>
        {campaign.cluster_reason}
      </p>

      {/* Action buttons */}
      <div className="flex items-center gap-2 pt-1 border-t" style={{ borderColor: 'var(--border)' }}>
        <Link href={`/graph?campaign=${campaign.label}`} onClick={e => e.stopPropagation()}>
          <span className="flex items-center gap-1 text-xs font-medium hover:text-[var(--primary)] transition-colors"
            style={{ color: 'var(--muted)' }}>
            <Network size={11} /> Graph
          </span>
        </Link>
        <span className="text-[var(--border)]">·</span>
        <button
          onClick={e => { e.stopPropagation(); exportIOCs(campaign); }}
          className="flex items-center gap-1 text-xs font-medium hover:text-[var(--primary)] transition-colors"
          style={{ color: 'var(--muted)' }}>
          <Download size={11} /> Export IOCs
        </button>
      </div>
    </div>
  );
}

// ── IOC CSV export ────────────────────────────────────────────────────────
function exportIOCs(campaign) {
  const rows = [
    ['type','value','campaign','risk'],
    ...campaign.apks.map(a => ['sha256', a.sha256, campaign.label, a.risk_level]),
    ...campaign.domains.map(d => ['domain', d, campaign.label, '']),
    ...campaign.ips.map(ip => ['ip', ip, campaign.label, '']),
    ...campaign.certificates.map(c => ['certificate', c, campaign.label, '']),
  ];
  const csv = rows.map(r => r.join(',')).join('\n');
  const blob = new Blob([csv], { type: 'text/csv' });
  const url  = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `${campaign.label}-iocs.csv`;
  link.click();
  URL.revokeObjectURL(url);
}

// ── Campaign Detail Modal ─────────────────────────────────────────────────
function CampaignModal({ campaign, onClose }) {
  if (!campaign) return null;
  const cfg = STATUS_CFG[campaign.status] || STATUS_CFG.DORMANT;

  return (
    <div className="fixed inset-0 z-50 flex items-end sm:items-center justify-center p-4"
      style={{ background: 'rgba(0,0,0,0.6)', backdropFilter: 'blur(4px)' }}
      onClick={onClose}>
      <div
        className="w-full max-w-3xl max-h-[90vh] flex flex-col rounded-2xl overflow-hidden shadow-2xl"
        style={{ background: 'var(--glass-bg)', backdropFilter: 'blur(24px)', border: '1px solid var(--glass-border)' }}
        onClick={e => e.stopPropagation()}
      >
        {/* Modal header */}
        <div className="flex items-center justify-between px-6 py-4 border-b flex-shrink-0"
          style={{ borderColor: 'var(--border)' }}>
          <div className="flex items-center gap-3">
            <Activity size={16} style={{ color: cfg.color }} />
            <div>
              <p className="text-sm font-bold font-mono" style={{ color: 'var(--text)' }}>{campaign.label}</p>
              <p className="text-xs mt-0.5" style={{ color: 'var(--muted)' }}>
                {campaign.first_seen} → {campaign.last_seen}
              </p>
            </div>
            <StatusBadge status={campaign.status} />
          </div>
          <div className="flex items-center gap-2">
            <button onClick={() => exportIOCs(campaign)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all hover:border-[var(--primary)] hover:text-[var(--primary)]"
              style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
              <Download size={12} /> Export IOCs
            </button>
            <button onClick={onClose}
              className="w-8 h-8 rounded-lg flex items-center justify-center hover:bg-[var(--surface-2)] transition-colors"
              style={{ color: 'var(--muted)' }}>
              <X size={15} />
            </button>
          </div>
        </div>

        {/* Modal body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {/* Sparkline timeline */}
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider mb-3" style={{ color: 'var(--muted)' }}>
              APK Discovery Timeline
            </p>
            <div style={{ height: 80 }}>
              <Sparkline data={campaign.sparkline} color={cfg.color} />
            </div>
          </div>

          {/* LLM summary */}
          <div className="p-4 rounded-xl" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
            <p className="text-xs font-semibold uppercase tracking-wider mb-2" style={{ color: 'var(--muted)' }}>Campaign Intelligence</p>
            <p className="text-sm leading-relaxed" style={{ color: 'var(--text)' }}>{campaign.llm_summary}</p>
          </div>

          {/* APKs in campaign */}
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider mb-3" style={{ color: 'var(--muted)' }}>
              Member APKs ({campaign.apks.length})
            </p>
            <div className="space-y-1.5">
              {campaign.apks.map(apk => (
                <div key={apk.sha256}
                  className="flex items-center gap-4 px-4 py-2.5 rounded-lg"
                  style={{ background: 'var(--surface-2)' }}>
                  <div className="w-8 h-8 rounded-lg flex items-center justify-center text-xs font-bold font-mono flex-shrink-0"
                    style={{ background: apk.risk_level === 'CRITICAL' ? 'var(--danger-dim)' : 'var(--warning-dim)',
                             color: apk.risk_level === 'CRITICAL' ? 'var(--danger)' : 'var(--warning)' }}>
                    {Math.round(apk.risk_score)}
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="text-xs font-medium" style={{ color: 'var(--text)' }}>{apk.app_name}</p>
                    <p className="text-[10px] font-mono truncate" style={{ color: 'var(--muted)' }}>{apk.package}</p>
                  </div>
                  <RiskBadge level={apk.risk_level} />
                  <Link href={`/analyze/${apk.sha256}`}>
                    <ExternalLink size={12} style={{ color: 'var(--primary)', flexShrink: 0 }} />
                  </Link>
                </div>
              ))}
            </div>
          </div>

          {/* Shared infra */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            {[
              { label: 'Domains / IPs', icon: Globe,   items: [...campaign.domains, ...campaign.ips], color: '#38bdf8' },
              { label: 'Certificates',  icon: FileKey,  items: campaign.certificates,                  color: '#a855f7' },
              { label: 'Target Brands', icon: Tag,      items: campaign.targeted_brands,               color: '#f59e0b' },
            ].map(({ label, icon: Icon, items, color }) => (
              <div key={label}>
                <div className="flex items-center gap-1.5 mb-2">
                  <Icon size={12} style={{ color }} />
                  <p className="text-[10px] font-semibold uppercase tracking-wider" style={{ color: 'var(--muted)' }}>{label}</p>
                </div>
                <div className="space-y-1">
                  {items.map(item => (
                    <div key={item} className="px-3 py-1.5 rounded-md text-xs font-mono truncate"
                      style={{ background: `${color}12`, color, border: `1px solid ${color}25` }}>
                      {item}
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>

          {/* Action buttons */}
          <div className="flex gap-3 pt-2 border-t" style={{ borderColor: 'var(--border)' }}>
            <Link href={`/graph?campaign=${campaign.label}`}>
              <button className="flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors"
                style={{ background: 'var(--primary-dim)', color: 'var(--primary)' }}>
                <Network size={14} /> View in Fraud Graph
              </button>
            </Link>
            <button
              onClick={() => {}}
              className="flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border transition-colors hover:border-[var(--warning)] hover:text-[var(--warning)]"
              style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
              <Shield size={14} /> Report to CERT-In
            </button>
            {campaign.status !== 'DISRUPTED' && (
              <button
                onClick={() => {}}
                className="flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border transition-colors hover:border-[var(--success)] hover:text-[var(--success)]"
                style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
                <CheckCheck size={14} /> Mark Disrupted
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}


// ── CampaignsPage ─────────────────────────────────────────────────────────
export default function CampaignsPage({ theme, switchTheme, themes }) {
  const [campaigns, setCampaigns] = useState(MOCK_CAMPAIGNS);
  const [selected, setSelected]   = useState(null);
  const [loading, setLoading]     = useState(false);

  useEffect(() => {
    setLoading(true);
    listCampaigns({ page: 1, page_size: 50 })
      .then(r => { const d = r.data?.data?.items; if (d?.length) setCampaigns(d); })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const summary = {
    active:   campaigns.filter(c => c.status === 'ACTIVE').length,
    total:    campaigns.reduce((s, c) => s + (c.apk_count || 0), 0),
    brands:   [...new Set(campaigns.flatMap(c => c.targeted_brands || []))].length,
    disrupted:campaigns.filter(c => c.status === 'DISRUPTED').length,
  };

  return (
    <Layout theme={theme} switchTheme={switchTheme} themes={themes}>
      <div className="space-y-5">
        {/* Summary strip */}
        <div className="grid grid-cols-4 gap-3">
          {[
            { label:'Active',    value: summary.active,    color:'#ef4444' },
            { label:'Total APKs',value: summary.total,     color:'#6366f1' },
            { label:'Brands Targeted', value: summary.brands, color:'#f59e0b' },
            { label:'Disrupted', value: summary.disrupted, color:'#10b981' },
          ].map(({ label, value, color }) => (
            <div key={label} className="flex items-center justify-between px-4 py-3 rounded-xl"
              style={{ background: 'var(--glass-bg)', backdropFilter: 'blur(20px)', border: `1px solid ${color}28` }}>
              <div>
                <p className="text-2xl font-bold font-mono tabular-nums" style={{ color }}>{value}</p>
                <p className="text-[11px] font-medium mt-0.5" style={{ color: 'var(--muted)' }}>{label}</p>
              </div>
            </div>
          ))}
        </div>

        {/* Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-2 gap-4">
          {campaigns.map(c => (
            <CampaignCard key={c.id} campaign={c} onClick={setSelected} />
          ))}
        </div>
      </div>

      {/* Detail modal */}
      {selected && <CampaignModal campaign={selected} onClose={() => setSelected(null)} />}
    </Layout>
  );
}
