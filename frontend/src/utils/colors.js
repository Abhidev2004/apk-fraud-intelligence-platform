// Risk level → color mapping
export const RISK_COLORS = {
  CRITICAL: { bg: 'rgba(239,68,68,0.15)', text: '#ef4444', border: 'rgba(239,68,68,0.3)', glow: '#ef4444' },
  HIGH:     { bg: 'rgba(245,158,11,0.15)', text: '#f59e0b', border: 'rgba(245,158,11,0.3)', glow: '#f59e0b' },
  MEDIUM:   { bg: 'rgba(99,102,241,0.15)', text: '#6366f1', border: 'rgba(99,102,241,0.3)', glow: '#6366f1' },
  LOW:      { bg: 'rgba(16,185,129,0.15)', text: '#10b981', border: 'rgba(16,185,129,0.3)', glow: '#10b981' },
  UNKNOWN:  { bg: 'rgba(100,116,139,0.15)', text: '#64748b', border: 'rgba(100,116,139,0.3)', glow: '#64748b' },
};

// Neo4j node type → color
export const NODE_COLORS = {
  APK:         '#6366f1',  // indigo  — mallware sample
  Certificate: '#38bdf8',  // sky     — signing identity
  Permission:  '#f59e0b',  // amber   — capability
  Domain:      '#10b981',  // emerald — C2 infrastructure
  IP:          '#ef4444',  // red     — threat IP
  IPAddress:   '#ef4444',  // alias for backend label
  Campaign:    '#a855f7',  // purple  — attribution cluster
  Developer:   '#fb923c',  // orange  — threat actor
  Brand:       '#f43f5e',  // rose    — impersonation target
};

// Status → badge color
export const STATUS_COLORS = {
  complete:  { bg: 'rgba(16,185,129,0.15)',  text: '#10b981' },
  analyzing: { bg: 'rgba(99,102,241,0.15)',  text: '#6366f1' },
  pending:   { bg: 'rgba(100,116,139,0.15)', text: '#64748b' },
  failed:    { bg: 'rgba(239,68,68,0.15)',   text: '#ef4444' },
};

// Donut chart colors for risk distribution
export const DONUT_COLORS = ['#ef4444', '#f59e0b', '#6366f1', '#10b981'];

// Bar chart color
export const BAR_COLOR = '#6366f1';

// Alert severity
export const SEVERITY_COLORS = {
  CRITICAL: '#ef4444',
  HIGH:     '#f59e0b',
  MEDIUM:   '#6366f1',
  LOW:      '#10b981',
  INFO:     '#38bdf8',
};
