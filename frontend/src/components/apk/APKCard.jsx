import { ExternalLink, Clock, Shield, Package } from 'lucide-react';
import Link from 'next/link';
import clsx from 'clsx';
import { RiskBadge, StatusBadge } from '@/components/ui';
import { RISK_COLORS } from '@/utils/colors';

function timeAgo(iso) {
  if (!iso) return '';
  const secs = Math.floor((Date.now() - new Date(iso)) / 1000);
  if (secs < 60)   return `${secs}s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400)return `${Math.floor(secs / 3600)}h ago`;
  return new Date(iso).toLocaleDateString();
}

export default function APKCard({ apk, compact = false }) {
  const {
    sha256, app_name, package_name, risk_score = 0,
    risk_level = 'UNKNOWN', analysis_status, created_at,
    file_name, version_name,
  } = apk;

  const c = RISK_COLORS[risk_level] || RISK_COLORS.UNKNOWN;
  const scoreWidth = `${Math.min(risk_score, 100)}%`;

  if (compact) {
    return (
      <Link href={`/analyze/${sha256}`}>
        <div className="flex items-center gap-3 px-4 py-3 rounded-xl hover:bg-[var(--surface-2)] transition-colors cursor-pointer group">
          <div
            className="w-9 h-9 rounded-lg flex items-center justify-center flex-shrink-0 text-xs font-bold"
            style={{ background: c.bg, color: c.text }}
          >
            {Math.round(risk_score)}
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-sm font-medium truncate" style={{ color: 'var(--text)' }}>
              {app_name || file_name || sha256.slice(0, 16)}
            </p>
            <p className="text-xs truncate" style={{ color: 'var(--muted)' }}>{package_name}</p>
          </div>
          <RiskBadge level={risk_level} />
          <ExternalLink size={13} className="opacity-0 group-hover:opacity-60 transition-opacity flex-shrink-0" style={{ color: 'var(--primary)' }} />
        </div>
      </Link>
    );
  }

  return (
    <Link href={`/analyze/${sha256}`}>
      <div className="glass rounded-2xl p-5 hover:scale-[1.01] transition-all duration-200 cursor-pointer group" style={{ border: `1px solid ${c.border}` }}>
        {/* Header */}
        <div className="flex items-start justify-between gap-3 mb-4">
          <div className="flex items-center gap-3 min-w-0">
            <div
              className="w-10 h-10 rounded-xl flex items-center justify-center flex-shrink-0"
              style={{ background: c.bg }}
            >
              <Package size={18} style={{ color: c.text }} />
            </div>
            <div className="min-w-0">
              <p className="text-sm font-semibold truncate" style={{ color: 'var(--text)' }}>
                {app_name || file_name || 'Unknown App'}
              </p>
              <p className="text-xs truncate mt-0.5" style={{ color: 'var(--muted)' }}>
                {package_name}
                {version_name && <span className="ml-2">v{version_name}</span>}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 flex-shrink-0">
            <StatusBadge status={analysis_status} />
            <RiskBadge level={risk_level} />
          </div>
        </div>

        {/* Risk score bar */}
        <div className="space-y-1.5 mb-4">
          <div className="flex justify-between text-xs">
            <span style={{ color: 'var(--muted)' }}>Risk Score</span>
            <span className="font-mono font-bold" style={{ color: c.text }}>{Math.round(risk_score)}/100</span>
          </div>
          <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--surface-2)' }}>
            <div
              className="h-full rounded-full transition-all duration-700"
              style={{ width: scoreWidth, background: c.text }}
            />
          </div>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1 text-xs" style={{ color: 'var(--muted)' }}>
            <Clock size={11} />
            {timeAgo(created_at)}
          </div>
          <div className="flex items-center gap-1 text-xs font-mono" style={{ color: 'var(--muted)' }}>
            <Shield size={11} />
            {sha256.slice(0, 12)}…
          </div>
          <ExternalLink size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" style={{ color: 'var(--primary)' }} />
        </div>
      </div>
    </Link>
  );
}
