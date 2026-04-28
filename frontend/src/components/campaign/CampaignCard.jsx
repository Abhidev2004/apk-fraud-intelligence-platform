import { Layers, Calendar, TrendingUp, ChevronRight, Activity } from 'lucide-react';
import Link from 'next/link';
import clsx from 'clsx';

const STATUS_STYLE = {
  active:   { color: '#10b981', bg: 'rgba(16,185,129,0.15)' },
  growing:  { color: '#f59e0b', bg: 'rgba(245,158,11,0.15)' },
  dormant:  { color: '#64748b', bg: 'rgba(100,116,139,0.15)' },
  resolved: { color: '#6366f1', bg: 'rgba(99,102,241,0.15)' },
};

export function CampaignCard({ campaign }) {
  const {
    id, label, apk_count = 0, status = 'active',
    first_seen, last_seen,
  } = campaign;

  const s = STATUS_STYLE[status] || STATUS_STYLE.dormant;
  const dayspan = first_seen && last_seen
    ? Math.max(1, Math.round((new Date(last_seen) - new Date(first_seen)) / 86400000))
    : null;

  return (
    <Link href={`/campaigns/${id}`}>
      <div className="glass rounded-2xl p-5 hover:scale-[1.01] transition-all duration-200 cursor-pointer group" style={{ border: `1px solid ${s.color}33` }}>
        {/* Header */}
        <div className="flex items-start justify-between gap-2 mb-4">
          <div className="flex items-center gap-3">
            <div
              className="w-9 h-9 rounded-xl flex items-center justify-center flex-shrink-0"
              style={{ background: s.bg }}
            >
              <Activity size={16} style={{ color: s.color }} />
            </div>
            <div>
              <p className="text-sm font-semibold font-mono" style={{ color: 'var(--text)' }}>
                {label || `CLUSTER-${String(id).padStart(3, '0')}`}
              </p>
              <span
                className="text-[10px] px-1.5 py-0.5 rounded-full font-medium uppercase tracking-wide"
                style={{ background: s.bg, color: s.color }}
              >
                {status}
              </span>
            </div>
          </div>
          <ChevronRight size={16} className="opacity-0 group-hover:opacity-60 transition-opacity mt-1 flex-shrink-0" style={{ color: s.color }} />
        </div>

        {/* Stats row */}
        <div className="grid grid-cols-3 gap-2">
          <div className="flex flex-col items-center p-2 rounded-xl" style={{ background: 'var(--surface-2)' }}>
            <Layers size={12} style={{ color: 'var(--muted)' }} className="mb-1" />
            <span className="text-base font-bold font-mono" style={{ color: 'var(--text)' }}>{apk_count}</span>
            <span className="text-[10px]" style={{ color: 'var(--muted)' }}>APKs</span>
          </div>
          <div className="flex flex-col items-center p-2 rounded-xl" style={{ background: 'var(--surface-2)' }}>
            <Calendar size={12} style={{ color: 'var(--muted)' }} className="mb-1" />
            <span className="text-base font-bold font-mono" style={{ color: 'var(--text)' }}>{dayspan ?? '—'}</span>
            <span className="text-[10px]" style={{ color: 'var(--muted)' }}>Days</span>
          </div>
          <div className="flex flex-col items-center p-2 rounded-xl" style={{ background: 'var(--surface-2)' }}>
            <TrendingUp size={12} style={{ color: 'var(--muted)' }} className="mb-1" />
            <span className="text-base font-bold font-mono" style={{ color: s.color }}>
              {status === 'growing' ? '+' : ''}{apk_count}
            </span>
            <span className="text-[10px]" style={{ color: 'var(--muted)' }}>Scale</span>
          </div>
        </div>
      </div>
    </Link>
  );
}

export function CampaignTimeline({ campaigns = [] }) {
  if (!campaigns.length) return (
    <div className="flex items-center justify-center py-8 text-sm" style={{ color: 'var(--muted)' }}>
      No campaigns to display
    </div>
  );

  return (
    <div className="relative pl-6">
      {/* Vertical line */}
      <div className="absolute left-2 top-2 bottom-2 w-px" style={{ background: 'var(--border)' }} />

      <div className="space-y-4">
        {campaigns.map((c, i) => {
          const s = STATUS_STYLE[c.status] || STATUS_STYLE.dormant;
          return (
            <div key={c.id || i} className="relative">
              {/* Dot */}
              <div
                className="absolute -left-4 top-2 w-2.5 h-2.5 rounded-full border-2 flex-shrink-0"
                style={{ background: s.color, borderColor: 'var(--bg)' }}
              />

              <div className="glass rounded-xl p-3 ml-2 hover:bg-[var(--surface-2)] transition-colors">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-semibold" style={{ color: 'var(--text)' }}>
                    {c.label || `CLUSTER-${String(c.id).padStart(3, '0')}`}
                  </span>
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded" style={{ background: s.bg, color: s.color }}>
                    {c.apk_count} APKs
                  </span>
                </div>
                <p className="text-[10px] mt-1" style={{ color: 'var(--muted)' }}>
                  {c.first_seen
                    ? `First seen: ${new Date(c.first_seen).toLocaleDateString()}`
                    : 'Recently detected'}
                </p>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
