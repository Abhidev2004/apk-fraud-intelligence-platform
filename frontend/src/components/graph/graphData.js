import { NODE_COLORS } from '@/utils/colors';

// ── Node sizing by type ───────────────────────────────────────────────────
export function nodeSize(type, riskScore = 50) {
  switch (type) {
    case 'Campaign':    return 34;
    case 'Brand':       return 24;
    case 'APK':         return Math.max(12, Math.min(28, 12 + (riskScore / 100) * 16));
    case 'Certificate': return 18;
    case 'Domain':      return 15;
    case 'IP':
    case 'IPAddress':   return 13;
    case 'Developer':   return 17;
    default:            return 12;
  }
}

export function nodeColor(type) {
  return NODE_COLORS[type] || '#6366f1';
}

/**
 * Edge color — handles BOTH mock names (BELONGS_TO, SIGNED_WITH)
 * AND backend names (MEMBER_OF, SIGNED_BY, TARGETS, HOSTED_ON).
 */
export function edgeColor(relationship) {
  const m = {
    // Backend relationship names
    MEMBER_OF:     '#6366f1',  // indigo   — APK belongs to campaign
    SIGNED_BY:     '#38bdf8',  // sky      — APK signed by certificate
    CALLS:         '#10b981',  // emerald  — APK calls C2 domain
    RESOLVES_TO:   '#f59e0b',  // amber    — domain resolves to IP
    IMPERSONATES:  '#ef4444',  // red      — APK impersonates brand
    TARGETS:       '#f43f5e',  // rose     — campaign targets brand
    HOSTED_ON:     '#64748b',  // slate    — IP hosts domain

    // Mock / legacy relationship names (kept for backward compat)
    BELONGS_TO:    '#6366f1',
    SIGNED_WITH:   '#38bdf8',
    SHARES_CERT:   '#a855f7',
    DEVELOPED_BY:  '#fb923c',
  };
  return m[relationship] || '#4b5563';
}

/** Human-readable edge label for display in legend/tooltips */
export function edgeLabel(relationship) {
  const m = {
    MEMBER_OF:    'Member Of',
    BELONGS_TO:   'Member Of',
    SIGNED_BY:    'Signed By',
    SIGNED_WITH:  'Signed By',
    CALLS:        'Calls C2',
    RESOLVES_TO:  'Resolves To',
    IMPERSONATES: 'Impersonates',
    TARGETS:      'Targets',
    HOSTED_ON:    'Hosted On',
    DEVELOPED_BY: 'Developed By',
    SHARES_CERT:  'Shares Cert',
  };
  return m[relationship] || relationship;
}

// ── Rich mock graph — realistic Indian banking fraud campaign ─────────────
export const MOCK_GRAPH = {
  nodes: [
    // ── Campaigns ──────────────────────────────────────────────────────────
    { id: 'camp1', type: 'Campaign', label: 'CLUSTER-SBIFRAUD-01',
      risk_score: 92, campaign_size: 5, description: 'Targeting SBI/HDFC customers' },
    { id: 'camp2', type: 'Campaign', label: 'CLUSTER-UPIPHISH-02',
      risk_score: 78, campaign_size: 3, description: 'UPI payment fraud ring' },

    // ── APKs — Campaign 1 (SBI/HDFC impersonation) ─────────────────────────
    { id: 'apk1', type: 'APK', label: 'SBI Fake v1',
      package: 'com.sbi.mobile.fake', risk_score: 95, risk_level: 'CRITICAL',
      sha256: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2' },
    { id: 'apk2', type: 'APK', label: 'SBI Fake v2',
      package: 'com.sbi.mobile.fake2', risk_score: 91, risk_level: 'CRITICAL',
      sha256: 'b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3' },
    { id: 'apk3', type: 'APK', label: 'HDFC Overlay',
      package: 'com.hdfc.netbanking.overlay', risk_score: 84, risk_level: 'CRITICAL',
      sha256: 'c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4' },
    { id: 'apk4', type: 'APK', label: 'NetBanking Clone',
      package: 'net.banking.secure.clone', risk_score: 76, risk_level: 'HIGH',
      sha256: 'd4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5' },
    { id: 'apk5', type: 'APK', label: 'KYC Stealer Pro',
      package: 'com.kyc.update.app', risk_score: 81, risk_level: 'CRITICAL',
      sha256: 'e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6' },

    // ── APKs — Campaign 2 (UPI/Paytm fraud) ────────────────────────────────
    { id: 'apk6', type: 'APK', label: 'Paytm Clone',
      package: 'com.paytm.wallet.fake', risk_score: 73, risk_level: 'HIGH',
      sha256: 'f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1' },
    { id: 'apk7', type: 'APK', label: 'GPay Fake',
      package: 'com.google.android.apps.gpay.fake', risk_score: 68, risk_level: 'HIGH',
      sha256: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f611' },
    { id: 'apk8', type: 'APK', label: 'UPI Logger',
      package: 'com.upi.logger.hidden', risk_score: 71, risk_level: 'HIGH',
      sha256: 'b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6b2c322' },

    // ── Certificates ───────────────────────────────────────────────────────
    { id: 'cert1', type: 'Certificate',
      label: 'CN=Secure Mobile Services', self_signed: true,
      sha1: 'aabbccddeeff001122334455667788990011aabb' },
    { id: 'cert2', type: 'Certificate',
      label: 'CN=Digital Banking Corp', self_signed: true,
      sha1: '001122334455667788990011aabbccddeeffaabb' },

    // ── C2 Domains ─────────────────────────────────────────────────────────
    { id: 'dom1', type: 'Domain', label: 'sbi-kyc-update.xyz',
      abuse_score: 97, is_phishing: true, country: 'RU' },
    { id: 'dom2', type: 'Domain', label: 'secure-banking-in.top',
      abuse_score: 91, is_phishing: true, country: 'RU' },
    { id: 'dom3', type: 'Domain', label: 'paytm-wallet-bonus.xyz',
      abuse_score: 74, is_phishing: true, country: 'NL' },
    { id: 'dom4', type: 'Domain', label: 'verify-upi-account.cc',
      abuse_score: 82, is_phishing: true, country: 'NL' },

    // ── Threat IPs ─────────────────────────────────────────────────────────
    { id: 'ip1', type: 'IP', label: '185.220.101.42',
      country: 'RU', abuse_score: 99, asn: 'AS9032 Edis GmbH' },
    { id: 'ip2', type: 'IP', label: '45.142.212.10',
      country: 'NL', abuse_score: 88, asn: 'AS200651 Baxet Group' },

    // ── Targeted Brands ────────────────────────────────────────────────────
    { id: 'brand1', type: 'Brand', label: 'State Bank of India',
      package_name: 'com.sbi.SBIFreedomPlus' },
    { id: 'brand2', type: 'Brand', label: 'HDFC Bank',
      package_name: 'com.snapwork.hdfc' },
    { id: 'brand3', type: 'Brand', label: 'Paytm',
      package_name: 'net.one97.paytm' },
    { id: 'brand4', type: 'Brand', label: 'Google Pay',
      package_name: 'com.google.android.apps.nbu.paisa.user' },

    // ── Threat Actor / Developer ────────────────────────────────────────────
    { id: 'dev1', type: 'Developer', label: 'TA-IndiaBankFraud',
      description: 'Suspected threat actor group' },
  ],

  edges: [
    // Campaign memberships
    { id: 'e1',  source: 'apk1', target: 'camp1', relationship: 'BELONGS_TO' },
    { id: 'e2',  source: 'apk2', target: 'camp1', relationship: 'BELONGS_TO' },
    { id: 'e3',  source: 'apk3', target: 'camp1', relationship: 'BELONGS_TO' },
    { id: 'e4',  source: 'apk4', target: 'camp1', relationship: 'BELONGS_TO' },
    { id: 'e5',  source: 'apk5', target: 'camp1', relationship: 'BELONGS_TO' },
    { id: 'e6',  source: 'apk6', target: 'camp2', relationship: 'BELONGS_TO' },
    { id: 'e7',  source: 'apk7', target: 'camp2', relationship: 'BELONGS_TO' },
    { id: 'e8',  source: 'apk8', target: 'camp2', relationship: 'BELONGS_TO' },

    // Certificate signing (shared cert = strong attribution signal)
    { id: 'e9',  source: 'apk1', target: 'cert1', relationship: 'SIGNED_WITH' },
    { id: 'e10', source: 'apk2', target: 'cert1', relationship: 'SIGNED_WITH' },
    { id: 'e11', source: 'apk3', target: 'cert1', relationship: 'SIGNED_WITH' },
    { id: 'e12', source: 'apk4', target: 'cert1', relationship: 'SIGNED_WITH' },
    { id: 'e13', source: 'apk5', target: 'cert2', relationship: 'SIGNED_WITH' },
    { id: 'e14', source: 'apk6', target: 'cert2', relationship: 'SIGNED_WITH' },
    { id: 'e15', source: 'apk7', target: 'cert2', relationship: 'SIGNED_WITH' },
    { id: 'e16', source: 'apk8', target: 'cert2', relationship: 'SIGNED_WITH' },

    // C2 calls (APK → Domain = command-and-control)
    { id: 'e17', source: 'apk1', target: 'dom1', relationship: 'CALLS' },
    { id: 'e18', source: 'apk2', target: 'dom1', relationship: 'CALLS' },
    { id: 'e19', source: 'apk3', target: 'dom2', relationship: 'CALLS' },
    { id: 'e20', source: 'apk5', target: 'dom2', relationship: 'CALLS' },
    { id: 'e21', source: 'apk6', target: 'dom3', relationship: 'CALLS' },
    { id: 'e22', source: 'apk7', target: 'dom3', relationship: 'CALLS' },
    { id: 'e23', source: 'apk8', target: 'dom4', relationship: 'CALLS' },

    // DNS resolution (Domain → IP)
    { id: 'e24', source: 'dom1', target: 'ip1', relationship: 'RESOLVES_TO' },
    { id: 'e25', source: 'dom2', target: 'ip1', relationship: 'RESOLVES_TO' },
    { id: 'e26', source: 'dom3', target: 'ip2', relationship: 'RESOLVES_TO' },
    { id: 'e27', source: 'dom4', target: 'ip2', relationship: 'RESOLVES_TO' },

    // Brand impersonation (red edges = active fraud targeting)
    { id: 'e28', source: 'apk1', target: 'brand1', relationship: 'IMPERSONATES' },
    { id: 'e29', source: 'apk2', target: 'brand1', relationship: 'IMPERSONATES' },
    { id: 'e30', source: 'apk3', target: 'brand2', relationship: 'IMPERSONATES' },
    { id: 'e31', source: 'apk4', target: 'brand1', relationship: 'IMPERSONATES' },
    { id: 'e32', source: 'apk6', target: 'brand3', relationship: 'IMPERSONATES' },
    { id: 'e33', source: 'apk7', target: 'brand4', relationship: 'IMPERSONATES' },

    // Developer attribution
    { id: 'e34', source: 'dev1', target: 'apk4', relationship: 'DEVELOPED_BY' },
    { id: 'e35', source: 'dev1', target: 'apk5', relationship: 'DEVELOPED_BY' },
    { id: 'e36', source: 'dev1', target: 'apk8', relationship: 'DEVELOPED_BY' },
  ],
};

// ── Transform API response to our internal format ─────────────────────────
export function normalizeGraphData(apiData) {
  if (!apiData) return { nodes: [], edges: [] };

  const nodes = (apiData.nodes || []).map(n => {
    const props = n.properties || {};
    const type  = n.type || n.labels?.[0] || props.type || 'APK';

    // Generate a human-readable label based on node type
    let label = n.label;
    if (!label || label === n.id) {
      switch (type) {
        case 'APK':
          label = props.app_name
            || (props.package_name ? props.package_name.split('.').pop() : null)
            || n.id?.slice(0, 12) + '…';
          break;
        case 'Certificate':
          label = props.subject_cn
            || (n.id ? n.id.slice(0, 8) + '…' : 'Unknown Cert');
          break;
        case 'Domain':
          label = props.fqdn || n.id;
          break;
        case 'IPAddress':
        case 'IP':
          label = props.address || n.id;
          if (props.country_code) label += ` [${props.country_code}]`;
          break;
        case 'Campaign':
          label = props.label || n.id;
          if (props.apk_count) label += ` (${props.apk_count})`;
          break;
        case 'Brand':
          label = props.name || n.id;
          break;
        case 'Developer':
          label = props.handle || n.id;
          break;
        default:
          label = n.id;
      }
    }

    return {
      id:         n.id || props.sha256 || props.fqdn || props.address || String(Math.random()),
      type,
      label,
      risk_score: props.risk_score  || 50,
      risk_level: props.risk_level  || 'UNKNOWN',
      // preserve all properties for NodePanel display
      ...props,
    };
  });

  const edges = (apiData.edges || apiData.relationships || []).map((e, i) => ({
    id:           e.id || `e${i}`,
    source:       e.source || e.from || e.start,
    target:       e.target || e.to   || e.end,
    // backend sends 'type', frontend uses 'relationship'
    relationship: e.relationship || e.type || e.label || 'RELATED',
  }));

  return { nodes, edges };
}

// ── Filter option constants ───────────────────────────────────────────────
export const NODE_TYPES  = ['APK','Campaign','Certificate','Domain','IP','Brand','Developer'];
export const RISK_LEVELS = ['CRITICAL','HIGH','MEDIUM','LOW'];
