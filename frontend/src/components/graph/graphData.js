import { NODE_COLORS } from '@/utils/colors';

// ── Node sizing by type ───────────────────────────────────────────────────
export function nodeSize(type, riskScore = 50) {
  switch (type) {
    case 'Campaign':    return 32;
    case 'Brand':       return 22;
    case 'APK':         return Math.max(12, Math.min(26, 12 + (riskScore / 100) * 14));
    case 'Certificate': return 16;
    case 'Domain':      return 13;
    case 'IP':          return 11;
    case 'Developer':   return 15;
    default:            return 12;
  }
}

export function nodeColor(type) {
  return NODE_COLORS[type] || '#6366f1';
}

export function edgeColor(relationship) {
  const m = {
    BELONGS_TO:    '#6366f1',
    SIGNED_WITH:   '#38bdf8',
    CALLS:         '#10b981',
    RESOLVES_TO:   '#f59e0b',
    IMPERSONATES:  '#ef4444',
    SHARES_CERT:   '#a855f7',
    DEVELOPED_BY:  '#fb923c',
  };
  return m[relationship] || '#4b5563';
}

// ── Rich mock graph ───────────────────────────────────────────────────────
export const MOCK_GRAPH = {
  nodes: [
    // Campaigns
    { id: 'camp1', type: 'Campaign',    label: 'CLUSTER-001', risk_score: 90, campaign_size: 5  },
    { id: 'camp2', type: 'Campaign',    label: 'CLUSTER-002', risk_score: 75, campaign_size: 3  },

    // APKs — cluster 1
    { id: 'apk1',  type: 'APK', label: 'SBI Fake v1',       package: 'com.sbi.fake',     risk_score: 92, risk_level: 'CRITICAL' },
    { id: 'apk2',  type: 'APK', label: 'SBI Fake v2',       package: 'com.sbi.fake2',    risk_score: 88, risk_level: 'CRITICAL' },
    { id: 'apk3',  type: 'APK', label: 'HDFC Overlay',      package: 'com.hdfc.overlay', risk_score: 81, risk_level: 'CRITICAL' },
    { id: 'apk4',  type: 'APK', label: 'NetBanking Clone',  package: 'net.banking.clone',risk_score: 74, risk_level: 'HIGH'     },
    { id: 'apk5',  type: 'APK', label: 'KYC Stealer',       package: 'com.kyc.app',      risk_score: 79, risk_level: 'HIGH'     },

    // APKs — cluster 2
    { id: 'apk6',  type: 'APK', label: 'Paytm Clone',       package: 'com.paytm.fake',   risk_score: 71, risk_level: 'HIGH'     },
    { id: 'apk7',  type: 'APK', label: 'GPay Fake',         package: 'com.gpay.fake',    risk_score: 66, risk_level: 'HIGH'     },
    { id: 'apk8',  type: 'APK', label: 'UPI Logger',        package: 'com.upi.logger',   risk_score: 68, risk_level: 'HIGH'     },

    // Certificates
    { id: 'cert1', type: 'Certificate', label: 'CN=Unknown CA',       self_signed: true  },
    { id: 'cert2', type: 'Certificate', label: 'CN=Dev-Corp-2026',     self_signed: true  },

    // Domains / IPs
    { id: 'dom1',  type: 'Domain', label: 'sbi-kyc-update.xyz',    abuse_score: 95 },
    { id: 'dom2',  type: 'Domain', label: 'secure-banking-in.top', abuse_score: 88 },
    { id: 'dom3',  type: 'Domain', label: 'paytm-secure.xyz',      abuse_score: 72 },
    { id: 'ip1',   type: 'IP',     label: '185.220.101.42',         country: 'RU'  },
    { id: 'ip2',   type: 'IP',     label: '45.142.212.10',          country: 'NL'  },

    // Brands
    { id: 'brand1',type: 'Brand', label: 'State Bank of India' },
    { id: 'brand2',type: 'Brand', label: 'HDFC Bank'           },
    { id: 'brand3',type: 'Brand', label: 'Paytm'               },

    // Developer
    { id: 'dev1',  type: 'Developer', label: 'anon-dev-001' },
  ],

  edges: [
    // Campaign memberships
    { source: 'apk1',  target: 'camp1', relationship: 'BELONGS_TO' },
    { source: 'apk2',  target: 'camp1', relationship: 'BELONGS_TO' },
    { source: 'apk3',  target: 'camp1', relationship: 'BELONGS_TO' },
    { source: 'apk4',  target: 'camp1', relationship: 'BELONGS_TO' },
    { source: 'apk5',  target: 'camp1', relationship: 'BELONGS_TO' },
    { source: 'apk6',  target: 'camp2', relationship: 'BELONGS_TO' },
    { source: 'apk7',  target: 'camp2', relationship: 'BELONGS_TO' },
    { source: 'apk8',  target: 'camp2', relationship: 'BELONGS_TO' },

    // Cert sharing
    { source: 'apk1',  target: 'cert1', relationship: 'SIGNED_WITH' },
    { source: 'apk2',  target: 'cert1', relationship: 'SIGNED_WITH' },
    { source: 'apk3',  target: 'cert1', relationship: 'SIGNED_WITH' },
    { source: 'apk4',  target: 'cert1', relationship: 'SIGNED_WITH' },
    { source: 'apk5',  target: 'cert2', relationship: 'SIGNED_WITH' },
    { source: 'apk6',  target: 'cert2', relationship: 'SIGNED_WITH' },
    { source: 'apk7',  target: 'cert2', relationship: 'SIGNED_WITH' },
    { source: 'apk8',  target: 'cert2', relationship: 'SIGNED_WITH' },

    // C2 calls
    { source: 'apk1',  target: 'dom1', relationship: 'CALLS' },
    { source: 'apk2',  target: 'dom1', relationship: 'CALLS' },
    { source: 'apk3',  target: 'dom2', relationship: 'CALLS' },
    { source: 'apk6',  target: 'dom3', relationship: 'CALLS' },
    { source: 'apk7',  target: 'dom3', relationship: 'CALLS' },
    { source: 'dom1',  target: 'ip1',  relationship: 'RESOLVES_TO' },
    { source: 'dom2',  target: 'ip1',  relationship: 'RESOLVES_TO' },
    { source: 'dom3',  target: 'ip2',  relationship: 'RESOLVES_TO' },

    // Brand impersonation
    { source: 'apk1',  target: 'brand1', relationship: 'IMPERSONATES' },
    { source: 'apk2',  target: 'brand1', relationship: 'IMPERSONATES' },
    { source: 'apk3',  target: 'brand2', relationship: 'IMPERSONATES' },
    { source: 'apk6',  target: 'brand3', relationship: 'IMPERSONATES' },

    // Developer
    { source: 'dev1',  target: 'apk4',  relationship: 'DEVELOPED_BY' },
    { source: 'dev1',  target: 'apk5',  relationship: 'DEVELOPED_BY' },
  ],
};

// ── Transform API response to our format ──────────────────────────────────
export function normalizeGraphData(apiData) {
  const nodes = (apiData.nodes || []).map(n => ({
    id:         n.id || n.sha256 || String(Math.random()),
    type:       n.type || n.labels?.[0] || 'APK',
    label:      n.label || n.app_name || n.domain || n.id,
    risk_score: n.risk_score || n.properties?.risk_score || 50,
    risk_level: n.risk_level || n.properties?.risk_level || 'UNKNOWN',
    ...n.properties,
  }));
  const edges = (apiData.edges || apiData.relationships || []).map((e, i) => ({
    id:           e.id || `e${i}`,
    source:       e.source || e.from || e.start,
    target:       e.target || e.to   || e.end,
    relationship: e.relationship || e.label || e.type || 'RELATED',
  }));
  return { nodes, edges };
}

// ── Node type filter defaults ─────────────────────────────────────────────
export const NODE_TYPES = ['APK','Campaign','Certificate','Domain','IP','Brand','Developer'];
export const RISK_LEVELS = ['CRITICAL','HIGH','MEDIUM','LOW'];
