import { X, ExternalLink, Shield, Globe, Activity, AlertTriangle, Cpu, Award, Network, MapPin } from 'lucide-react';
import Link from 'next/link';
import { RiskBadge } from '@/components/ui';
import { NODE_COLORS } from '@/utils/colors';

function MetaRow({ label, value, mono = false }) {
  if (value === null || value === undefined || value === '') return null;
  return (
    <div className="flex items-start gap-3">
      <span className="text-xs w-24 flex-shrink-0 font-medium" style={{ color: 'var(--muted)' }}>{label}</span>
      <span className={`text-xs flex-1 break-all ${mono ? 'font-mono' : ''}`} style={{ color: 'var(--text)' }}>{String(value)}</span>
    </div>
  );
}

function ScoreBar({ value, label, color }) {
  if (value === null || value === undefined) return null;
  return (
    <div className="p-3 rounded-xl mb-3 space-y-1.5" style={{ background: 'var(--surface-2)' }}>
      <div className="flex justify-between text-xs">
        <span style={{ color: 'var(--muted)' }}>{label}</span>
        <span className="font-mono font-bold" style={{ color }}>{value}/100</span>
      </div>
      <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--border)' }}>
        <div className="h-full rounded-full transition-all" style={{ width: `${value}%`, background: color }} />
      </div>
    </div>
  );
}

// ── APK Panel ─────────────────────────────────────────────────────────────
function APKPanel({ node }) {
  const riskColor = { CRITICAL:'var(--danger)', HIGH:'var(--warning)', MEDIUM:'var(--primary)', LOW:'var(--success)' }[node.risk_level] || 'var(--muted)';
  return (
    <>
      <div className="flex items-start gap-3 mb-4">
        <div className="w-10 h-10 rounded-xl flex items-center justify-center flex-shrink-0 text-sm font-bold font-mono"
          style={{ background: 'var(--danger-dim)', color: riskColor }}>
          {Math.round(node.risk_score || 0)}
        </div>
        <div className="min-w-0">
          <p className="text-sm font-semibold truncate" style={{ color: 'var(--text)' }}>{node.label}</p>
          <p className="text-xs mt-0.5 font-mono truncate" style={{ color: 'var(--muted)' }}>{node.package || node.package_name}</p>
        </div>
      </div>
      <div className="mb-4">
        <RiskBadge level={node.risk_level || 'UNKNOWN'} />
      </div>
      <div className="space-y-2.5 mb-5">
        <MetaRow mono label="SHA-256"    value={node.sha256 ? node.sha256.slice(0,20)+'…' : node.id?.slice(0,20)} />
        <MetaRow      label="Package"    value={node.package || node.package_name} />
        <MetaRow      label="Risk Score" value={node.risk_score ? `${Math.round(node.risk_score)}/100` : null} />
      </div>
      {(node.sha256 || (node.id && !node.id.startsWith('apk'))) && (
        <Link href={`/analyze/${node.sha256 || node.id}`}>
          <button className="w-full py-2.5 rounded-xl text-sm font-medium transition-all"
            style={{ background: 'var(--primary)', color: 'white' }}>
            Open Full Report
          </button>
        </Link>
      )}
    </>
  );
}

// ── Domain Panel ──────────────────────────────────────────────────────────
function DomainPanel({ node }) {
  const abuseColor = node.abuse_score > 80 ? 'var(--danger)' : node.abuse_score > 50 ? 'var(--warning)' : 'var(--success)';
  return (
    <>
      <div className="flex items-center gap-2 mb-3">
        <Globe size={15} style={{ color: 'var(--info)' }} />
        <p className="text-sm font-semibold font-mono truncate" style={{ color: 'var(--text)' }}>{node.label}</p>
      </div>
      {node.is_phishing && (
        <div className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg mb-3"
          style={{ background: 'var(--danger-dim)', color: 'var(--danger)', border: '1px solid rgba(239,68,68,0.2)' }}>
          <AlertTriangle size={11} /> Confirmed phishing domain
        </div>
      )}
      <ScoreBar value={node.abuse_score} label="Abuse Score" color={abuseColor} />
      <div className="space-y-2.5">
        <MetaRow label="Registrar"  value={node.registrar} />
        <MetaRow label="Country"    value={node.country} />
        <MetaRow label="Registered" value={node.registered_at} />
      </div>
    </>
  );
}

// ── IP Panel ──────────────────────────────────────────────────────────────
function IPPanel({ node }) {
  const abuseColor = (node.abuse_score||0) > 80 ? 'var(--danger)' : (node.abuse_score||0) > 50 ? 'var(--warning)' : 'var(--muted)';
  return (
    <>
      <div className="flex items-center gap-2 mb-3">
        <Network size={15} style={{ color: 'var(--danger)' }} />
        <p className="text-sm font-semibold font-mono" style={{ color: 'var(--text)' }}>{node.label}</p>
      </div>
      <ScoreBar value={node.abuse_score} label="Abuse Score" color={abuseColor} />
      <div className="space-y-2.5">
        <MetaRow label="Country"     value={node.country} />
        <MetaRow label="ASN"         value={node.asn} mono />
        <MetaRow label="Malicious"   value={node.is_known_malicious ? 'Yes ⚠' : null} />
      </div>
      <a href={`https://www.abuseipdb.com/check/${node.label}`} target="_blank" rel="noopener noreferrer">
        <button className="w-full mt-4 py-2 rounded-xl text-xs font-medium flex items-center justify-center gap-2 border transition-colors hover:border-[var(--danger)] hover:text-[var(--danger)]"
          style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
          <ExternalLink size={11} /> Check AbuseIPDB
        </button>
      </a>
    </>
  );
}

// ── Certificate Panel ─────────────────────────────────────────────────────
function CertPanel({ node }) {
  return (
    <>
      <div className="flex items-center gap-2 mb-3">
        <Shield size={15} style={{ color: '#38bdf8' }} />
        <p className="text-sm font-semibold truncate" style={{ color: 'var(--text)' }}>{node.label || node.subject_cn}</p>
      </div>
      {node.self_signed && (
        <div className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg mb-3"
          style={{ background: 'var(--warning-dim)', color: 'var(--warning)', border: '1px solid rgba(251,191,36,0.2)' }}>
          <AlertTriangle size={11} /> Self-signed certificate
        </div>
      )}
      <div className="space-y-2.5">
        <MetaRow label="Subject CN" value={node.subject_cn} />
        <MetaRow label="SHA-1"      value={node.sha1 ? node.sha1.slice(0,16)+'…' : null} mono />
        <MetaRow label="Malicious"  value={node.is_known_malicious ? 'Known malicious' : null} />
        <MetaRow label="APK Count"  value={node.apk_count ? `${node.apk_count} APKs` : null} />
      </div>
    </>
  );
}

// ── Campaign Panel ────────────────────────────────────────────────────────
function CampaignPanel({ node, onHighlight }) {
  return (
    <>
      <div className="flex items-center gap-2 mb-4">
        <Activity size={15} style={{ color: '#a855f7' }} />
        <p className="text-sm font-semibold font-mono" style={{ color: 'var(--text)' }}>{node.label}</p>
      </div>
      <div className="grid grid-cols-2 gap-3 mb-4">
        {[
          { label: 'Members',  value: node.campaign_size || node.apk_count || '?', color: '#a855f7' },
          { label: 'Risk',     value: Math.round(node.risk_score || 0), color: 'var(--danger)' },
        ].map(({ label, value, color }) => (
          <div key={label} className="p-3 rounded-xl text-center" style={{ background: 'var(--surface-2)' }}>
            <p className="text-xl font-bold font-mono" style={{ color }}>{value}</p>
            <p className="text-[10px] mt-0.5" style={{ color: 'var(--muted)' }}>{label}</p>
          </div>
        ))}
      </div>
      {node.description && (
        <p className="text-xs mb-3 leading-relaxed" style={{ color: 'var(--muted)' }}>{node.description}</p>
      )}
      <button onClick={onHighlight}
        className="w-full py-2.5 rounded-xl text-sm font-medium border transition-colors hover:border-[var(--primary)] hover:text-[var(--primary)]"
        style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
        Highlight all members
      </button>
    </>
  );
}

// ── Brand Panel ───────────────────────────────────────────────────────────
function BrandPanel({ node }) {
  return (
    <>
      <div className="flex items-center gap-2 mb-3">
        <Award size={15} style={{ color: '#f43f5e' }} />
        <p className="text-sm font-semibold" style={{ color: 'var(--text)' }}>{node.label}</p>
      </div>
      <div className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg mb-4"
        style={{ background: 'rgba(244,63,94,0.1)', color: '#f43f5e', border: '1px solid rgba(244,63,94,0.2)' }}>
        <AlertTriangle size={11} /> Impersonation target
      </div>
      <div className="space-y-2.5">
        <MetaRow label="Package"    value={node.package_name} mono />
        <MetaRow label="Protected"  value={node.is_protected !== false ? 'Yes' : 'No'} />
      </div>
    </>
  );
}

// ── Developer / Threat Actor Panel ────────────────────────────────────────
function DeveloperPanel({ node }) {
  return (
    <>
      <div className="flex items-center gap-2 mb-3">
        <Cpu size={15} style={{ color: '#fb923c' }} />
        <p className="text-sm font-semibold" style={{ color: 'var(--text)' }}>{node.label}</p>
      </div>
      <div className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg mb-4"
        style={{ background: 'rgba(251,146,60,0.1)', color: '#fb923c', border: '1px solid rgba(251,146,60,0.2)' }}>
        <Shield size={11} /> Threat actor / developer
      </div>
      {node.description && (
        <p className="text-xs leading-relaxed" style={{ color: 'var(--muted)' }}>{node.description}</p>
      )}
    </>
  );
}

// ── Generic fallback panel ────────────────────────────────────────────────
function GenericPanel({ node }) {
  const color = NODE_COLORS[node.type] || '#6366f1';
  const skip  = new Set(['id','type','label','x','y','_type','_riskScore','_riskLevel','_package','_sha256','_abuseScore','_campSize','_selfSigned','_country','_asn','_description','_isPhishing','_subjectCn']);
  return (
    <>
      <div className="flex items-center gap-2 mb-4">
        <div className="w-3 h-3 rounded-full" style={{ background: color }} />
        <p className="text-xs font-semibold uppercase tracking-wider" style={{ color }}>{node.type}</p>
      </div>
      <p className="text-sm font-medium mb-4" style={{ color: 'var(--text)' }}>{node.label}</p>
      <div className="space-y-2.5">
        {Object.entries(node)
          .filter(([k]) => !skip.has(k))
          .map(([k, v]) => (
            <MetaRow key={k} label={k.replace(/_/g,' ')} value={typeof v === 'object' ? JSON.stringify(v) : String(v)} />
          ))}
      </div>
    </>
  );
}

// ── Main NodePanel export ─────────────────────────────────────────────────
export default function NodePanel({ node, onClose, onHighlightCampaign }) {
  if (!node) return null;

  const color = NODE_COLORS[node.type] || '#6366f1';

  return (
    <>
      {/* Transparent backdrop (click to close) */}
      <div className="fixed inset-0 z-30" onClick={onClose} />

      {/* Side panel */}
      <div
        className="fixed right-0 top-14 bottom-0 z-40 w-72 glass border-l flex flex-col"
        style={{ borderColor: 'var(--border)', animation: 'slide-in-right 0.25s ease' }}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b" style={{ borderColor: 'var(--border)' }}>
          <div className="flex items-center gap-2">
            <div className="w-2.5 h-2.5 rounded-full" style={{ background: color }} />
            <span className="text-xs font-semibold uppercase tracking-wider" style={{ color: 'var(--muted)' }}>
              {node.type}
            </span>
          </div>
          <button onClick={onClose}
            className="w-6 h-6 rounded-lg flex items-center justify-center hover:bg-[var(--surface-2)] transition-colors"
            style={{ color: 'var(--muted)' }}>
            <X size={13} />
          </button>
        </div>

        {/* Scrollable content */}
        <div className="flex-1 overflow-y-auto p-4">
          {node.type === 'APK'         && <APKPanel        node={node} />}
          {node.type === 'Domain'      && <DomainPanel     node={node} />}
          {(node.type === 'IP' || node.type === 'IPAddress') && <IPPanel node={node} />}
          {node.type === 'Certificate' && <CertPanel       node={node} />}
          {node.type === 'Campaign'    && <CampaignPanel   node={node} onHighlight={() => onHighlightCampaign?.(node.id)} />}
          {node.type === 'Brand'       && <BrandPanel      node={node} />}
          {node.type === 'Developer'   && <DeveloperPanel  node={node} />}
          {!['APK','Domain','IP','IPAddress','Certificate','Campaign','Brand','Developer'].includes(node.type) && (
            <GenericPanel node={node} />
          )}
        </div>
      </div>
    </>
  );
}
