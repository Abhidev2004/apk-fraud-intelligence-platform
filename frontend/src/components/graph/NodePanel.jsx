import { X, ExternalLink, Shield, Globe, Activity, AlertTriangle } from 'lucide-react';
import Link from 'next/link';
import { RiskBadge } from '@/components/ui';
import { NODE_COLORS } from '@/utils/colors';

function MetaRow({ label, value }) {
  if (!value) return null;
  return (
    <div className="flex items-start gap-3">
      <span className="text-xs w-24 flex-shrink-0 font-medium" style={{ color: 'var(--muted)' }}>{label}</span>
      <span className="text-xs font-mono flex-1" style={{ color: 'var(--text)' }}>{value}</span>
    </div>
  );
}

function APKPanel({ node }) {
  return (
    <>
      <div className="flex items-start gap-3 mb-4">
        <div className="w-10 h-10 rounded-xl flex items-center justify-center flex-shrink-0 text-sm font-bold font-mono"
          style={{ background: 'var(--danger-dim)', color: 'var(--danger)' }}>
          {Math.round(node.risk_score || 0)}
        </div>
        <div>
          <p className="text-sm font-semibold" style={{ color: 'var(--text)' }}>{node.label}</p>
          <p className="text-xs mt-0.5 font-mono" style={{ color: 'var(--muted)' }}>{node.package || node.package_name}</p>
        </div>
      </div>
      <div className="mb-4">
        <RiskBadge level={node.risk_level || 'UNKNOWN'} />
      </div>
      <div className="space-y-2.5 mb-5">
        <MetaRow label="SHA-256"  value={node.sha256 ? node.sha256.slice(0,20)+'…' : node.id?.slice(0,20)} />
        <MetaRow label="Package"  value={node.package || node.package_name} />
        <MetaRow label="Version"  value={node.version_name} />
        <MetaRow label="Risk Score" value={node.risk_score ? `${Math.round(node.risk_score)}/100` : null} />
      </div>
      {node.id && !node.id.startsWith('apk') || node.sha256 ? (
        <Link href={`/analyze/${node.sha256 || node.id}`}>
          <button className="w-full py-2.5 rounded-xl text-sm font-medium transition-all"
            style={{ background: 'var(--primary)', color: 'white' }}>
            Open Full Report
          </button>
        </Link>
      ) : null}
    </>
  );
}

function DomainPanel({ node }) {
  const abuseColor = node.abuse_score > 80 ? 'var(--danger)' : node.abuse_score > 50 ? 'var(--warning)' : 'var(--success)';
  return (
    <>
      <div className="flex items-center gap-2 mb-4">
        <Globe size={16} style={{ color: 'var(--info)' }} />
        <p className="text-sm font-semibold font-mono" style={{ color: 'var(--text)' }}>{node.label}</p>
      </div>
      {node.abuse_score !== undefined && (
        <div className="p-3 rounded-xl mb-4 space-y-1" style={{ background: 'var(--surface-2)' }}>
          <div className="flex justify-between text-xs">
            <span style={{ color: 'var(--muted)' }}>Abuse Score</span>
            <span className="font-mono font-bold" style={{ color: abuseColor }}>{node.abuse_score}/100</span>
          </div>
          <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--border)' }}>
            <div className="h-full rounded-full" style={{ width: `${node.abuse_score}%`, background: abuseColor }} />
          </div>
        </div>
      )}
      <div className="space-y-2.5">
        <MetaRow label="Registrar"  value={node.registrar} />
        <MetaRow label="Registered" value={node.registered_at} />
        <MetaRow label="Country"    value={node.country} />
        <MetaRow label="Linked APKs" value={node.linked_apks ? `${node.linked_apks} APKs` : null} />
      </div>
    </>
  );
}

function CampaignPanel({ node, onHighlight }) {
  return (
    <>
      <div className="flex items-center gap-2 mb-4">
        <Activity size={16} style={{ color: '#a855f7' }} />
        <p className="text-sm font-semibold font-mono" style={{ color: 'var(--text)' }}>{node.label}</p>
      </div>
      <div className="grid grid-cols-2 gap-3 mb-4">
        {[
          { label: 'Members',  value: node.campaign_size || '?', color: '#a855f7' },
          { label: 'Risk',     value: Math.round(node.risk_score || 0), color: 'var(--danger)' },
        ].map(({ label, value, color }) => (
          <div key={label} className="p-3 rounded-xl text-center" style={{ background: 'var(--surface-2)' }}>
            <p className="text-xl font-bold font-mono" style={{ color }}>{value}</p>
            <p className="text-[10px] mt-0.5" style={{ color: 'var(--muted)' }}>{label}</p>
          </div>
        ))}
      </div>
      <button onClick={onHighlight}
        className="w-full py-2.5 rounded-xl text-sm font-medium border transition-colors hover:border-[var(--primary)] hover:text-[var(--primary)]"
        style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
        Highlight all members
      </button>
    </>
  );
}

function GenericPanel({ node }) {
  const color = NODE_COLORS[node.type] || '#6366f1';
  return (
    <>
      <div className="flex items-center gap-2 mb-4">
        <div className="w-3 h-3 rounded-full" style={{ background: color }} />
        <p className="text-xs font-semibold uppercase tracking-wider" style={{ color }}>{node.type}</p>
      </div>
      <p className="text-sm font-medium mb-4" style={{ color: 'var(--text)' }}>{node.label}</p>
      <div className="space-y-2.5">
        {Object.entries(node).filter(([k]) => !['id','type','label','x','y'].includes(k)).map(([k, v]) => (
          <MetaRow key={k} label={k.replace(/_/g,' ')} value={typeof v === 'object' ? JSON.stringify(v) : String(v)} />
        ))}
      </div>
    </>
  );
}

export default function NodePanel({ node, onClose, onHighlightCampaign }) {
  if (!node) return null;

  return (
    <>
      {/* Backdrop */}
      <div className="fixed inset-0 z-30" onClick={onClose} />

      {/* Panel */}
      <div
        className="fixed right-0 top-14 bottom-0 z-40 w-72 glass border-l flex flex-col"
        style={{ borderColor: 'var(--border)', animation: 'slide-in 0.25s ease' }}
      >
        {/* Header */}
        <div className="flex items-center justify-between p-4 border-b" style={{ borderColor: 'var(--border)' }}>
          <div className="flex items-center gap-2">
            <div className="w-2.5 h-2.5 rounded-full" style={{ background: NODE_COLORS[node.type] || '#6366f1' }} />
            <span className="text-xs font-semibold uppercase tracking-wider" style={{ color: 'var(--muted)' }}>
              {node.type}
            </span>
          </div>
          <button onClick={onClose} className="w-6 h-6 rounded-lg flex items-center justify-center hover:bg-[var(--surface-2)] transition-colors" style={{ color: 'var(--muted)' }}>
            <X size={13} />
          </button>
        </div>

        {/* Content */}
        <div className="flex-1 overflow-y-auto p-4">
          {node.type === 'APK'      && <APKPanel      node={node} />}
          {node.type === 'Domain'   && <DomainPanel   node={node} />}
          {node.type === 'IP'       && <DomainPanel   node={node} />}
          {node.type === 'Campaign' && <CampaignPanel node={node} onHighlight={() => onHighlightCampaign?.(node.id)} />}
          {!['APK','Domain','IP','Campaign'].includes(node.type) && <GenericPanel node={node} />}
        </div>
      </div>
    </>
  );
}
