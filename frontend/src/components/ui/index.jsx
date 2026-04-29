import clsx from 'clsx';
import { RISK_COLORS, SEVERITY_COLORS, STATUS_COLORS } from '@/utils/colors';

// ── Badge ────────────────────────────────────────────────────────────────

export function RiskBadge({ level, className }) {
  const c = RISK_COLORS[level?.toUpperCase()] || RISK_COLORS.UNKNOWN;
  return (
    <span
      className={clsx('inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold tracking-wide uppercase border', className)}
      style={{ background: c.bg, color: c.text, borderColor: c.border }}
    >
      {level || 'UNKNOWN'}
    </span>
  );
}

export function SeverityBadge({ severity, className }) {
  const color = SEVERITY_COLORS[severity?.toUpperCase()] || 'var(--muted)';
  return (
    <span
      className={clsx('inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold uppercase', className)}
      style={{ background: `var(--fallback-${color.replace('var(--','').replace(')','')}-dim,oklch(${color}/0.15))`, color, border: `1px solid ${color}` }}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status, className }) {
  const c = STATUS_COLORS[status] || STATUS_COLORS.pending;
  return (
    <span
      className={clsx('inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium capitalize', className)}
      style={{ background: c.bg, color: c.text }}
    >
      {status === 'analyzing' && (
        <span className="w-1.5 h-1.5 rounded-full pulse-dot" style={{ background: c.text }} />
      )}
      {status}
    </span>
  );
}

// ── Card ─────────────────────────────────────────────────────────────────

export function Card({ children, className, glass = true, hover = false }) {
  return (
    <div
      className={clsx(
        'rounded-2xl p-5',
        glass ? 'glass' : 'bg-[var(--surface)]',
        hover && 'transition-all duration-200 hover:scale-[1.01] hover:shadow-lg cursor-pointer',
        className
      )}
    >
      {children}
    </div>
  );
}

// ── StatCard ─────────────────────────────────────────────────────────────

export function StatCard({ label, value, icon: Icon, colorVar = 'var(--primary)', trend, loading }) {
  // Try to use the -dim token for backgrounds if possible, or fallback to the same color
  const bg = colorVar.includes('var(--') ? `var(--fallback-${colorVar.replace('var(--','').replace(')','')}-dim,oklch(${colorVar}/0.15))` : `${colorVar}22`;
  
  return (
    <div className="stat-card glass p-5 flex flex-col gap-3 hover:scale-[1.02] transition-all duration-200">
      <div className="flex items-center justify-between">
        <span className="text-sm font-medium" style={{ color: 'var(--muted)' }}>{label}</span>
        <span
          className="w-9 h-9 flex items-center justify-center rounded-xl"
          style={{ background: bg, color: colorVar }}
        >
          {Icon && <Icon size={18} strokeWidth={2} />}
        </span>
      </div>
      {loading ? (
        <div className="skeleton h-8 w-24" />
      ) : (
        <div className="text-3xl font-bold tracking-tight" style={{ color: 'var(--text)' }}>
          {value ?? '—'}
        </div>
      )}
      {trend && (
        <p className="text-xs" style={{ color: 'var(--muted)' }}>{trend}</p>
      )}
    </div>
  );
}

// ── Spinner ───────────────────────────────────────────────────────────────

export function Spinner({ size = 20, color = 'var(--primary)' }) {
  return (
    <svg
      width={size} height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke={color}
      strokeWidth="2"
      strokeLinecap="round"
      className="animate-spin"
    >
      <path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" />
    </svg>
  );
}

// ── Alert Banner ──────────────────────────────────────────────────────────

export function AlertBanner({ type = 'info', children, onClose }) {
  const styles = {
    info:    { bg: 'var(--info-dim)',    color: 'var(--info)',    border: 'rgba(56,189,248,0.3)' },
    success: { bg: 'var(--success-dim)', color: 'var(--success)', border: 'rgba(16,185,129,0.3)' },
    warning: { bg: 'var(--warning-dim)', color: 'var(--warning)', border: 'rgba(245,158,11,0.3)' },
    error:   { bg: 'var(--danger-dim)',  color: 'var(--danger)',  border: 'rgba(239,68,68,0.3)' },
  };
  const s = styles[type] || styles.info;

  return (
    <div
      className="flex items-start gap-3 p-4 rounded-xl text-sm"
      style={{ background: s.bg, color: s.color, border: `1px solid ${s.border}` }}
    >
      <span className="flex-1">{children}</span>
      {onClose && (
        <button onClick={onClose} className="opacity-60 hover:opacity-100 transition-opacity text-lg leading-none">×</button>
      )}
    </div>
  );
}

// ── Button ────────────────────────────────────────────────────────────────

export function Button({ children, variant = 'primary', size = 'md', loading, icon: Icon, onClick, disabled, className, type = 'button' }) {
  const variants = {
    primary:  'bg-[var(--primary)] text-white hover:bg-indigo-500',
    ghost:    'bg-transparent border border-[var(--border)] text-[var(--muted)] hover:text-[var(--text)] hover:border-[var(--primary)]',
    danger:   'bg-[var(--danger)] text-white hover:bg-red-400',
    success:  'bg-[var(--success)] text-white hover:bg-emerald-400',
  };
  const sizes = {
    sm: 'px-3 py-1.5 text-xs gap-1.5',
    md: 'px-4 py-2 text-sm gap-2',
    lg: 'px-6 py-3 text-base gap-2.5',
  };

  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled || loading}
      className={clsx(
        'inline-flex items-center justify-center font-medium rounded-lg transition-all duration-150 disabled:opacity-50 disabled:cursor-not-allowed',
        variants[variant],
        sizes[size],
        className
      )}
    >
      {loading ? <Spinner size={14} color="currentColor" /> : Icon && <Icon size={14} />}
      {children}
    </button>
  );
}

// ── Modal ─────────────────────────────────────────────────────────────────

export function Modal({ open, onClose, title, children, width = 'max-w-lg' }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" style={{ background: 'rgba(0,0,0,0.7)' }} onClick={onClose}>
      <div
        className={clsx('glass rounded-2xl w-full shadow-2xl glow-primary', width)}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between p-5 border-b" style={{ borderColor: 'var(--border)' }}>
          <h3 className="text-base font-semibold" style={{ color: 'var(--text)' }}>{title}</h3>
          <button onClick={onClose} className="w-7 h-7 rounded-lg flex items-center justify-center hover:bg-[var(--surface-2)] text-[var(--muted)] hover:text-[var(--text)] transition-colors">×</button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}
