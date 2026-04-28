import { SeverityBadge } from '@/components/ui';
import { Clock, ExternalLink, Bell } from 'lucide-react';
import clsx from 'clsx';

function timeAgo(iso) {
  if (!iso) return '';
  const secs = Math.floor((Date.now() - new Date(iso)) / 1000);
  if (secs < 60)   return `${secs}s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400)return `${Math.floor(secs / 3600)}h ago`;
  return new Date(iso).toLocaleDateString();
}

const TYPE_LABELS = {
  high_risk_apk:                'High Risk APK',
  certstream_suspicious_domain: 'Certstream',
  campaign_growth:              'Campaign',
  yara_critical:                'YARA Match',
  brand_impersonation:          'Brand Impersonation',
  new_campaign:                 'New Campaign',
};

export function AlertBadge({ type }) {
  return (
    <span
      className="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-medium"
      style={{ background: 'var(--surface-2)', color: 'var(--muted)', border: '1px solid var(--border)' }}
    >
      {TYPE_LABELS[type] || type}
    </span>
  );
}

export function AlertFeed({ alerts = [], loading, compact = false }) {
  if (loading) {
    return (
      <div className="space-y-2">
        {[...Array(5)].map((_, i) => (
          <div key={i} className="skeleton h-14 rounded-xl" />
        ))}
      </div>
    );
  }

  if (!alerts.length) {
    return (
      <div className="flex flex-col items-center justify-center py-12 gap-3">
        <Bell size={32} style={{ color: 'var(--border)' }} />
        <p className="text-sm" style={{ color: 'var(--muted)' }}>No alerts found</p>
      </div>
    );
  }

  return (
    <div className="space-y-1">
      {alerts.map((alert, i) => (
        <div
          key={alert.id || i}
          className={clsx(
            'flex items-start gap-3 px-4 py-3 rounded-xl hover:bg-[var(--surface-2)] transition-colors group',
            !compact && 'border border-transparent hover:border-[var(--border)]'
          )}
        >
          <div className="flex-shrink-0 mt-0.5">
            <SeverityBadge severity={alert.severity} />
          </div>

          <div className="flex-1 min-w-0">
            <p className={clsx('font-medium truncate', compact ? 'text-xs' : 'text-sm')} style={{ color: 'var(--text)' }}>
              {alert.title || alert.description || 'Alert'}
            </p>
            <div className="flex items-center gap-2 mt-1">
              <AlertBadge type={alert.alert_type} />
              <span className="flex items-center gap-1 text-[10px]" style={{ color: 'var(--muted)' }}>
                <Clock size={10} />
                {timeAgo(alert.created_at)}
              </span>
            </div>
          </div>

          <ExternalLink
            size={12}
            className="opacity-0 group-hover:opacity-60 transition-opacity flex-shrink-0 mt-1"
            style={{ color: 'var(--primary)' }}
          />
        </div>
      ))}
    </div>
  );
}
