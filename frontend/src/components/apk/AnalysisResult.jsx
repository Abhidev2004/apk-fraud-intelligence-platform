import { useState } from 'react';
import { Bot, Shield, AlertTriangle, Link, FileCode, Key, Bug } from 'lucide-react';
import clsx from 'clsx';
import { RISK_COLORS } from '@/utils/colors';

// ── AI Explanation Card ───────────────────────────────────────────────────
export function ExplanationCard({ sha256, getExplain }) {
  const [audience, setAudience] = useState('investigator');
  const [text, setText] = useState(null);
  const [loading, setLoading] = useState(false);

  const fetch = async (aud) => {
    setLoading(true);
    try { setText(await getExplain(sha256, aud)); }
    catch { setText('AI explanation unavailable. Ensure ANTHROPIC_API_KEY is set.'); }
    finally { setLoading(false); }
  };

  return (
    <div className="glass-card p-5 fade-up">
      <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
        <div className="flex items-center gap-2">
          <span className="w-8 h-8 rounded-xl flex items-center justify-center" style={{ background: 'var(--primary-dim)' }}>
            <Bot size={16} style={{ color: 'var(--primary)' }} />
          </span>
          <h3 className="text-sm font-semibold" style={{ color: 'var(--text)' }}>AI Analysis</h3>
        </div>
        <div className="flex gap-1">
          {['investigator', 'technical', 'user'].map(a => (
            <button key={a} onClick={() => { setAudience(a); setText(null); }}
              className="text-xs px-2.5 py-1 rounded-lg capitalize transition-all"
              style={{ background: audience === a ? 'var(--primary)' : 'var(--surface-2)', color: audience === a ? 'white' : 'var(--muted)', border: '1px solid var(--border)' }}>
              {a}
            </button>
          ))}
        </div>
      </div>
      {text ? (
        <p className="text-sm leading-relaxed slide-in" style={{ color: 'var(--text)' }}>{text}</p>
      ) : (
        <button onClick={() => fetch(audience)} disabled={loading}
          className="w-full py-3 rounded-xl text-sm font-medium border-2 border-dashed transition-all hover:border-[var(--primary)] hover:text-[var(--primary)]"
          style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
          {loading ? 'Generating explanation…' : 'Generate AI explanation'}
        </button>
      )}
    </div>
  );
}

// ── Risk Factors List ─────────────────────────────────────────────────────
export function RiskFactors({ factors = [] }) {
  const maxPts = Math.max(...factors.map(f => f.points || f.score_contribution || 0), 1);
  const sorted = [...factors].sort((a, b) => (b.points || b.score_contribution || 0) - (a.points || a.score_contribution || 0));

  const getColor = (pts) => pts >= 20 ? 'var(--danger)' : pts >= 10 ? 'var(--warning)' : 'var(--primary)';

  if (!factors.length) return (
    <div className="glass-card p-5">
      <p className="text-sm text-center" style={{ color: 'var(--muted)' }}>No risk factors recorded.</p>
    </div>
  );

  return (
    <div className="glass-card p-5 fade-up">
      <div className="flex items-center gap-2 mb-4">
        <Shield size={16} style={{ color: 'var(--warning)' }} />
        <h3 className="text-sm font-semibold" style={{ color: 'var(--text)' }}>Risk Factors</h3>
        <span className="text-xs px-1.5 py-0.5 rounded font-mono" style={{ background: 'var(--surface-2)', color: 'var(--muted)' }}>{factors.length}</span>
      </div>
      <div className="space-y-3">
        {sorted.map((f, i) => {
          const pts = f.points || f.score_contribution || 0;
          const pct = (pts / maxPts) * 100;
          const col = getColor(pts);
          return (
            <div key={i} className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium truncate flex-1 mr-3" style={{ color: 'var(--text)' }}>
                  {f.description || f.factor_type || f.type}
                </span>
                <span className="font-mono font-bold flex-shrink-0" style={{ color: col }}>+{pts}</span>
              </div>
              <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--surface-2)' }}>
                <div className="h-full rounded-full factor-bar" style={{ width: `${pct}%`, background: col }} />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ── Brand Impersonation Alert ─────────────────────────────────────────────
export function BrandAlert({ brand }) {
  if (!brand?.similarity || brand.similarity < 0.6) return null;
  const pct = Math.round(brand.similarity * 100);
  return (
    <div className="glass-card p-5 fade-up glow-danger" style={{ border: '1px solid rgba(239,68,68,0.4)' }}>
      <div className="flex items-start gap-3">
        <AlertTriangle size={20} style={{ color: 'var(--danger)', flexShrink: 0, marginTop: 1 }} />
        <div className="flex-1">
          <p className="text-sm font-bold" style={{ color: 'var(--danger)' }}>Brand Impersonation Detected</p>
          <p className="text-xs mt-1" style={{ color: 'var(--muted)' }}>
            This APK impersonates <strong style={{ color: 'var(--text)' }}>{brand.best_match_brand || 'a financial institution'}</strong> with{' '}
            <span className="font-mono font-bold" style={{ color: 'var(--danger)' }}>{pct}%</span> icon similarity.
          </p>
          <div className="mt-3 flex items-center gap-2">
            <span className="text-xs px-2 py-0.5 rounded-full" style={{ background: 'var(--danger-dim)', color: 'var(--danger)' }}>
              Confidence: {pct >= 90 ? 'Very High' : pct >= 75 ? 'High' : 'Medium'}
            </span>
            {brand.best_match_brand && (
              <span className="text-xs px-2 py-0.5 rounded-full" style={{ background: 'var(--surface-2)', color: 'var(--muted)' }}>
                Target: {brand.best_match_brand}
              </span>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Technical Details Tabs ────────────────────────────────────────────────
const TABS = [
  { key: 'permissions', label: 'Permissions', icon: Key },
  { key: 'urls',        label: 'URLs / Domains', icon: Link },
  { key: 'yara',        label: 'YARA Matches', icon: Shield },
  { key: 'cert',        label: 'Certificate', icon: FileCode },
  { key: 'code',        label: 'Code Insights', icon: Bug },
];

const DANGEROUS_PERMS = new Set([
  'android.permission.READ_SMS','android.permission.SEND_SMS','android.permission.RECEIVE_SMS',
  'android.permission.READ_CONTACTS','android.permission.READ_CALL_LOG',
  'android.permission.RECORD_AUDIO','android.permission.CAMERA',
  'android.permission.ACCESS_FINE_LOCATION','android.permission.SYSTEM_ALERT_WINDOW',
  'android.permission.BIND_ACCESSIBILITY_SERVICE','android.permission.BIND_DEVICE_ADMIN',
  'android.permission.REQUEST_INSTALL_PACKAGES','android.permission.READ_PHONE_STATE',
]);

function PermissionsTab({ permissions = [] }) {
  const dangerous = permissions.filter(p => DANGEROUS_PERMS.has(p));
  const normal    = permissions.filter(p => !DANGEROUS_PERMS.has(p));
  return (
    <div className="space-y-3">
      {dangerous.length > 0 && (
        <div>
          <p className="text-xs font-semibold mb-2" style={{ color: 'var(--danger)' }}>Dangerous ({dangerous.length})</p>
          <div className="flex flex-wrap gap-2">
            {dangerous.map(p => (
              <span key={p} className="text-xs px-2 py-1 rounded-lg font-mono" style={{ background: 'var(--danger-dim)', color: 'var(--danger)', border: '1px solid rgba(239,68,68,0.25)' }}>
                {p.split('.').pop()}
              </span>
            ))}
          </div>
        </div>
      )}
      {normal.length > 0 && (
        <div>
          <p className="text-xs font-semibold mb-2" style={{ color: 'var(--muted)' }}>Normal ({normal.length})</p>
          <div className="flex flex-wrap gap-1.5">
            {normal.slice(0, 30).map(p => (
              <span key={p} className="text-xs px-1.5 py-0.5 rounded font-mono" style={{ background: 'var(--surface-2)', color: 'var(--muted)' }}>
                {p.split('.').pop()}
              </span>
            ))}
            {normal.length > 30 && <span className="text-xs" style={{ color: 'var(--muted)' }}>+{normal.length - 30} more</span>}
          </div>
        </div>
      )}
      {!permissions.length && <p className="text-xs" style={{ color: 'var(--muted)' }}>No permissions recorded.</p>}
    </div>
  );
}

function URLsTab({ urls = [], domains = [] }) {
  const all = [...new Set([...urls, ...domains])];
  if (!all.length) return <p className="text-xs" style={{ color: 'var(--muted)' }}>No network IOCs extracted.</p>;
  return (
    <div className="space-y-1.5 max-h-56 overflow-y-auto">
      {all.map((u, i) => (
        <div key={i} className="flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-mono" style={{ background: 'var(--surface-2)', color: 'var(--text)' }}>
          <Link size={10} style={{ color: 'var(--muted)', flexShrink: 0 }} />
          <span className="truncate flex-1">{u}</span>
        </div>
      ))}
    </div>
  );
}

function YaraTab({ hits = [] }) {
  if (!hits.length) return <p className="text-xs" style={{ color: 'var(--muted)' }}>No YARA matches found.</p>;
  const sevColor = { CRITICAL: 'var(--danger)', HIGH: 'var(--warning)', MEDIUM: 'var(--primary)', LOW: 'var(--success)' };
  return (
    <div className="space-y-2 max-h-56 overflow-y-auto">
      {hits.map((h, i) => (
        <div key={i} className="p-3 rounded-xl" style={{ background: 'var(--surface-2)', border: `1px solid ${sevColor[h.severity] || 'var(--border)'}33` }}>
          <div className="flex items-center gap-2 mb-1">
            <span className="text-xs font-bold font-mono" style={{ color: sevColor[h.severity] || 'var(--text)' }}>{h.rule_name}</span>
            <span className="text-[10px] px-1.5 py-0.5 rounded" style={{ background: `${sevColor[h.severity]}22`, color: sevColor[h.severity] }}>{h.severity}</span>
          </div>
          <p className="text-xs" style={{ color: 'var(--muted)' }}>{h.description}</p>
          {h.targeted_brands && <p className="text-xs mt-1" style={{ color: 'var(--warning)' }}>Targets: {h.targeted_brands}</p>}
        </div>
      ))}
    </div>
  );
}

function CertTab({ cert = {} }) {
  const isSelfSigned = cert.self_signed || cert.issuer === cert.subject;
  return (
    <div className="space-y-2">
      {isSelfSigned && (
        <div className="p-3 rounded-xl text-xs" style={{ background: 'var(--warning-dim)', color: 'var(--warning)', border: '1px solid rgba(245,158,11,0.3)' }}>
          Self-signed certificate detected — not from a trusted CA.
        </div>
      )}
      {[
        ['Subject / CN', cert.subject || cert.cn],
        ['Issuer',       cert.issuer],
        ['Valid From',   cert.valid_from],
        ['Valid To',     cert.valid_to],
        ['Serial',       cert.serial_number],
        ['Fingerprint',  cert.sha256_fingerprint],
      ].map(([label, value]) => value && (
        <div key={label} className="flex gap-3 text-xs">
          <span className="w-28 flex-shrink-0 font-medium" style={{ color: 'var(--muted)' }}>{label}</span>
          <span className="font-mono truncate" style={{ color: 'var(--text)' }}>{value}</span>
        </div>
      ))}
      {!Object.keys(cert).length && <p className="text-xs" style={{ color: 'var(--muted)' }}>Certificate info unavailable.</p>}
    </div>
  );
}

function CodeTab({ apkid = {}, patterns = {} }) {
  const hasData = Object.keys(apkid).length || Object.keys(patterns).length;
  if (!hasData) return <p className="text-xs" style={{ color: 'var(--muted)' }}>No code insights available.</p>;
  return (
    <div className="space-y-3">
      {Object.entries(apkid).map(([k, v]) => (
        <div key={k} className="flex items-start gap-2 text-xs">
          <Bug size={11} style={{ color: 'var(--muted)', flexShrink: 0, marginTop: 2 }} />
          <span className="font-medium w-28 flex-shrink-0" style={{ color: 'var(--muted)' }}>{k}</span>
          <span className="font-mono" style={{ color: 'var(--text)' }}>{Array.isArray(v) ? v.join(', ') : String(v)}</span>
        </div>
      ))}
      {Object.entries(patterns).filter(([,v]) => v).map(([k]) => (
        <div key={k} className="flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs" style={{ background: 'var(--warning-dim)', color: 'var(--warning)' }}>
          <AlertTriangle size={11} />
          {k.replace(/_/g, ' ')}
        </div>
      ))}
    </div>
  );
}

export function TechDetailsTabs({ analysis = {} }) {
  const [active, setActive] = useState('permissions');

  const tabContent = {
    permissions: <PermissionsTab permissions={analysis.permissions} />,
    urls:        <URLsTab urls={analysis.urls} domains={analysis.c2_domains} />,
    yara:        <YaraTab hits={analysis.yara_hits} />,
    cert:        <CertTab cert={analysis.certificate || {}} />,
    code:        <CodeTab apkid={analysis.apkid || {}} patterns={analysis.suspicious_patterns || {}} />,
  };

  return (
    <div className="glass-card overflow-hidden fade-up">
      {/* Tab bar */}
      <div className="flex border-b overflow-x-auto" style={{ borderColor: 'var(--border)' }}>
        {TABS.map(({ key, label, icon: Icon }) => (
          <button
            key={key}
            onClick={() => setActive(key)}
            className={clsx('flex items-center gap-1.5 px-4 py-3 text-xs font-medium whitespace-nowrap flex-shrink-0 transition-colors', active === key ? 'tab-active' : '')}
            style={{ color: active === key ? 'var(--primary)' : 'var(--muted)', borderBottom: active === key ? '2px solid var(--primary)' : '2px solid transparent' }}
          >
            <Icon size={12} />
            {label}
          </button>
        ))}
      </div>
      <div className="p-5 min-h-[160px]">{tabContent[active]}</div>
    </div>
  );
}
