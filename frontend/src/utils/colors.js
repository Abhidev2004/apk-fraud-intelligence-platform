// Risk level → color mapping
export const RISK_COLORS = {
  CRITICAL: { bg: 'var(--danger-dim)', text: 'var(--danger)', border: 'var(--danger-dim)', glow: 'var(--danger)' },
  HIGH:     { bg: 'var(--warning-dim)', text: 'var(--warning)', border: 'var(--warning-dim)', glow: 'var(--warning)' },
  MEDIUM:   { bg: 'var(--primary-dim)', text: 'var(--primary)', border: 'var(--primary-dim)', glow: 'var(--primary)' },
  LOW:      { bg: 'var(--success-dim)', text: 'var(--success)', border: 'var(--success-dim)', glow: 'var(--success)' },
  UNKNOWN:  { bg: 'var(--muted)', text: 'var(--text-2)', border: 'var(--muted)', glow: 'var(--text-2)' },
};

// Neo4j node type → color (SigmaJS Canvas rendering requires hex/rgb, but can fallback to CSS vars for SVG)
export const NODE_COLORS = {
  APK:         '#6366f1',  // primary
  Certificate: '#38bdf8',  // info
  Permission:  '#f59e0b',  // warning
  Domain:      '#10b981',  // success
  IP:          '#ef4444',  // danger
  IPAddress:   '#ef4444',  // danger
  Campaign:    '#a855f7',  // secondary
  Developer:   '#fb923c',  // accent
  Brand:       '#f43f5e',  // error variant
};

// Status → badge color
export const STATUS_COLORS = {
  complete:  { bg: 'var(--success-dim)',  text: 'var(--success)' },
  analyzing: { bg: 'var(--primary-dim)',  text: 'var(--primary)' },
  pending:   { bg: 'var(--muted)', text: 'var(--text-2)' },
  failed:    { bg: 'var(--danger-dim)',   text: 'var(--danger)' },
};

// Donut chart colors for risk distribution (SVG accepts CSS vars!)
export const DONUT_COLORS = ['var(--danger)', 'var(--warning)', 'var(--primary)', 'var(--success)'];

// Bar chart color
export const BAR_COLOR = 'var(--primary)';

// Alert severity
export const SEVERITY_COLORS = {
  CRITICAL: 'var(--danger)',
  HIGH:     'var(--warning)',
  MEDIUM:   'var(--primary)',
  LOW:      'var(--success)',
  INFO:     'var(--info)',
};
