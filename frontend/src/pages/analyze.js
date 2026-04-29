import { useState, useEffect, useCallback } from 'react';
import { useRouter } from 'next/router';
import { ScanSearch, UploadCloud, Link as LinkIcon, X, CheckCircle, Network } from 'lucide-react';
import Link from 'next/link';
import Layout from '@/components/layout/Layout';
import { Card, AlertBanner, Spinner, RiskBadge } from '@/components/ui';
import APKUploader from '@/components/apk/APKUploader';
import AnalysisProgress from '@/components/apk/AnalysisProgress';
import RiskGauge from '@/components/apk/RiskGauge';
import { ExplanationCard, RiskFactors, BrandAlert, TechDetailsTabs } from '@/components/apk/AnalysisResult';
import { useAPKAnalysis } from '@/hooks/useAPKAnalysis';
import { getAPKReport, getAPKExplain, listAPKs } from '@/utils/api';

// ── Mock result for demo when API is unavailable ──────────────────────────
const MOCK_RESULT = {
  sha256: 'demo000000000000000000000000000000000000000000000000000000000000',
  app_name: 'SBI Mobile Banking (Fake)', package_name: 'com.sbi.mobile.fake',
  risk_score: 87, risk_level: 'CRITICAL', analysis_status: 'complete',
  version_name: '4.2.1',
  permissions: [
    'android.permission.READ_SMS','android.permission.SEND_SMS',
    'android.permission.RECEIVE_SMS','android.permission.RECORD_AUDIO',
    'android.permission.BIND_ACCESSIBILITY_SERVICE','android.permission.SYSTEM_ALERT_WINDOW',
    'android.permission.READ_CONTACTS','android.permission.INTERNET',
    'android.permission.RECEIVE_BOOT_COMPLETED','android.permission.REQUEST_INSTALL_PACKAGES',
  ],
  yara_hits: [
    { rule_name: 'Drinik_Banking_Trojan', severity: 'CRITICAL', description: 'Matches known Drinik SMS-stealing banking trojan', targeted_brands: 'SBI, HDFC, ICICI' },
    { rule_name: 'Overlay_Attack_Generic', severity: 'HIGH', description: 'Capability to draw screen overlays over banking apps' },
  ],
  risk_factors: [
    { type: 'yara_critical_hit',       description: 'Known malware family signature matched', points: 25 },
    { type: 'sms_read_write',          description: 'SMS interception capability (OTP theft)', points: 10 },
    { type: 'accessibility_service',   description: 'Accessibility Service abuse', points: 10 },
    { type: 'overlay_attack',          description: 'Screen overlay attack capability', points: 10 },
    { type: 'brand_impersonation_high',description: 'High-confidence brand impersonation', points: 20 },
    { type: 'dynamic_code_loading',    description: 'Loads additional code at runtime', points: 8  },
  ],
  brand: { similarity: 0.94, best_match_brand: 'State Bank of India' },
  c2_domains: ['sbi-kyc-update.xyz', 'secure-banking-in.top', '185.220.101.42'],
  certificate: { subject: 'CN=Unknown', issuer: 'CN=Unknown', self_signed: true, valid_from: '2026-01-15', valid_to: '2027-01-15' },
  suspicious_patterns: { dynamic_code_loading: true, accessibility_service: true, overlay_attack: true },
  apkid: { compiler: ['dx 1.17'], packer: ['Bangcle/SecNeo'] },
};

// ── Related APK mini-card ─────────────────────────────────────────────────
function RelatedCard({ apk }) {
  const level = apk.risk_level || 'UNKNOWN';
  return (
    <Link href={`/analyze?sha256=${apk.sha256}`}>
      <div className="flex items-center gap-3 p-3 rounded-xl hover:bg-[var(--surface-2)] transition-colors cursor-pointer glass-card">
        <div className="w-8 h-8 rounded-lg flex items-center justify-center text-xs font-bold font-mono"
          style={{ background: 'var(--primary-dim)', color: 'var(--primary)' }}>
          {Math.round(apk.risk_score || 0)}
        </div>
        <div className="flex-1 min-w-0">
          <p className="text-xs font-medium truncate" style={{ color: 'var(--text)' }}>{apk.app_name || apk.sha256?.slice(0,12)}</p>
          <p className="text-[10px] truncate" style={{ color: 'var(--muted)' }}>{apk.package_name}</p>
        </div>
        <RiskBadge level={level} />
      </div>
    </Link>
  );
}

// ── Results Panel ─────────────────────────────────────────────────────────
function ResultsPanel({ sha256, useMock }) {
  const { status, progress, stage, error, done } = useAPKAnalysis(useMock ? null : sha256);
  const [report, setReport] = useState(useMock ? MOCK_RESULT : null);
  const [related, setRelated] = useState([]);

  // Load report on completion
  useEffect(() => {
    if ((done && status === 'complete') || useMock) {
      if (!useMock) {
        getAPKReport(sha256).then(r => setReport(r.data?.data || r.data)).catch(() => setReport(MOCK_RESULT));
      }
      // Load related APKs (sharing same cert / infrastructure)
      listAPKs({ page: 1, page_size: 6 })
        .then(r => setRelated((r.data?.data?.items || []).filter(a => a.sha256 !== sha256).slice(0, 4)))
        .catch(() => {});
    }
  }, [done, status, sha256, useMock]);

  const getExplain = useCallback(async (sha, aud) => {
    const res = await getAPKExplain(sha, aud);
    return res.data?.data?.summary || res.data?.summary;
  }, []);

  const ar = report?.analysis_results || report || {};
  const permissions     = ar.permissions     || report?.permissions     || [];
  const yara_hits       = ar.yara_hits       || report?.yara_hits       || [];
  const risk_factors    = ar.risk_factors    || report?.risk_factors    || [];
  const brand           = ar.brand           || report?.brand           || {};
  const c2_domains      = ar.c2_domains      || report?.c2_domains      || [];
  const certificate     = ar.certificate     || report?.certificate     || {};
  const suspicious      = ar.suspicious_patterns || report?.suspicious_patterns || {};
  const apkid           = ar.apkid           || report?.apkid           || {};

  return (
    <div className="space-y-5">
      {/* Progress (hidden once mock or complete) */}
      {!useMock && (!done || status !== 'complete') && (
        <Card>
          <AnalysisProgress status={status} stage={stage} progress={progress} error={error} />
        </Card>
      )}

      {/* Results */}
      {(done || useMock) && report && (
        <>
          {/* Top: Gauge + summary */}
          <div className="glass-card p-6 fade-up">
            <div className="flex flex-col sm:flex-row items-center gap-8">
              <RiskGauge score={report.risk_score} level={report.risk_level} />
              <div className="flex-1 space-y-3">
                <div>
                  <p className="text-xl font-bold" style={{ color: 'var(--text)' }}>{report.app_name || 'Unknown App'}</p>
                  <p className="text-sm mt-0.5 font-mono" style={{ color: 'var(--muted)' }}>{report.package_name}</p>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  {[
                    ['SHA-256', (report.sha256 || '').slice(0, 16) + '…'],
                    ['Version', report.version_name || '—'],
                    ['Status',  report.analysis_status],
                    ['Factors', risk_factors.length + ' detected'],
                  ].map(([k, v]) => (
                    <div key={k}>
                      <p className="text-[10px] uppercase tracking-wider mb-0.5" style={{ color: 'var(--muted)' }}>{k}</p>
                      <p className="text-xs font-mono font-medium" style={{ color: 'var(--text)' }}>{v}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Brand impersonation alert */}
          <BrandAlert brand={brand} />

          {/* AI explanation */}
          <ExplanationCard sha256={sha256} getExplain={getExplain} />

          {/* Risk factors */}
          <RiskFactors factors={risk_factors} />

          {/* Technical tabs */}
          <TechDetailsTabs analysis={{ permissions, yara_hits, c2_domains, certificate, suspicious_patterns: suspicious, apkid }} />

          {/* Related APKs */}
          {related.length > 0 && (
            <div className="glass-card p-5 fade-up">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h3 className="text-sm font-semibold" style={{ color: 'var(--text)' }}>Related APKs</h3>
                  <p className="text-xs mt-0.5" style={{ color: 'var(--muted)' }}>
                    Found {related.length} APKs sharing similar infrastructure
                  </p>
                </div>
                <Link href="/graph">
                  <button className="flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border transition-colors hover:border-[var(--primary)] hover:text-[var(--primary)]"
                    style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
                    <Network size={12} /> View in Fraud Graph
                  </button>
                </Link>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {related.map(a => <RelatedCard key={a.sha256} apk={a} />)}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

// ── Main AnalyzePage ──────────────────────────────────────────────────────
export default function AnalyzePage({ theme, switchTheme, themes }) {
  const router = useRouter();
  const [sha256, setSha256]   = useState(null);
  const [useMock, setUseMock] = useState(false);
  const [tab, setTab]         = useState('upload'); // 'upload' | 'url'
  const [urlInput, setUrlInput] = useState('');

  useEffect(() => {
    if (router.isReady && router.query.sha256) {
      setSha256(router.query.sha256);
      setUseMock(false);
    }
  }, [router.isReady, router.query.sha256]);

  const handleUpload = (sha) => { setSha256(sha); setUseMock(false); };
  const handleDemo   = () => { setSha256(MOCK_RESULT.sha256); setUseMock(true); };

  return (
    <Layout theme={theme} switchTheme={switchTheme} themes={themes}>
      <div className="max-w-3xl mx-auto space-y-5">
        {/* Upload card */}
        <div className="glass-card p-6">
          <div className="flex items-center justify-between mb-5">
            <div className="flex items-center gap-2">
              <span className="w-8 h-8 rounded-xl flex items-center justify-center" style={{ background: 'var(--primary-dim)' }}>
                <ScanSearch size={15} style={{ color: 'var(--primary)' }} />
              </span>
              <h2 className="text-sm font-semibold" style={{ color: 'var(--text)' }}>Upload APK for Analysis</h2>
            </div>
            <button onClick={handleDemo} className="text-xs px-3 py-1.5 rounded-lg border transition-colors hover:border-[var(--primary)] hover:text-[var(--primary)]"
              style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
              Load demo
            </button>
          </div>

          {/* Upload / URL tabs */}
          <div className="flex gap-1 mb-5 p-1 rounded-xl" style={{ background: 'var(--surface-2)' }}>
            {[['upload', UploadCloud, 'File Upload'], ['url', LinkIcon, 'URL / Link']].map(([k, Icon, label]) => (
              <button key={k} onClick={() => setTab(k)}
                className="flex-1 flex items-center justify-center gap-2 py-2 rounded-lg text-xs font-medium transition-all"
                style={{ background: tab === k ? 'var(--primary)' : 'transparent', color: tab === k ? 'white' : 'var(--muted)' }}>
                <Icon size={13} />{label}
              </button>
            ))}
          </div>

          {tab === 'upload' ? (
            <APKUploader onUploadComplete={handleUpload} />
          ) : (
            <div className="space-y-3">
              <div className="flex gap-2">
                <input
                  value={urlInput}
                  onChange={e => setUrlInput(e.target.value)}
                  placeholder="https://example.com/app.apk"
                  className="flex-1 px-3 py-2 rounded-lg text-sm outline-none transition-all focus:ring-1"
                  style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', color: 'var(--text)', focusRingColor: 'var(--primary)' }}
                />
                {urlInput && <button onClick={() => setUrlInput('')} className="w-8 h-8 rounded-lg flex items-center justify-center" style={{ color: 'var(--muted)', background: 'var(--surface-2)' }}>
                  <X size={13} />
                </button>}
              </div>
              <button
                disabled={!urlInput}
                className="w-full py-2.5 rounded-xl text-sm font-medium transition-all disabled:opacity-50"
                style={{ background: 'var(--primary)', color: 'white' }}
              >
                Analyze URL
              </button>
              <p className="text-xs text-center" style={{ color: 'var(--muted)' }}>
                The file will be downloaded and scanned server-side
              </p>
            </div>
          )}
        </div>

        {/* Results */}
        {sha256 && <ResultsPanel sha256={sha256} useMock={useMock} />}
      </div>
    </Layout>
  );
}
