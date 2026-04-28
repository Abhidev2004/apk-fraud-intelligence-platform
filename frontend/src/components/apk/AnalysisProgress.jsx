import { CheckCircle, AlertTriangle, Clock, Cpu, Search, Shield, Network, Tag } from 'lucide-react';
import clsx from 'clsx';

const STAGES = [
  { key: 'upload',       label: 'Upload',        icon: CheckCircle  },
  { key: 'mobsf',        label: 'MobSF Scan',    icon: Search       },
  { key: 'deep_analysis',label: 'Deep Analysis', icon: Cpu          },
  { key: 'yara',         label: 'YARA Match',    icon: Shield       },
  { key: 'brand',        label: 'Brand Check',   icon: Tag          },
  { key: 'graph',        label: 'Graph Ingest',  icon: Network      },
  { key: 'scoring',      label: 'Risk Scoring',  icon: AlertTriangle },
];

function stageIndex(key) {
  return STAGES.findIndex(s => s.key === key || key?.includes(s.key));
}

export default function AnalysisProgress({ status, stage, progress, error }) {
  const currentIdx = stageIndex(stage);

  return (
    <div className="space-y-4">
      {/* Progress bar */}
      <div className="space-y-2">
        <div className="flex justify-between text-xs" style={{ color: 'var(--muted)' }}>
          <span className="capitalize font-medium" style={{ color: 'var(--text)' }}>
            {status === 'failed' ? 'Analysis failed' : status === 'complete' ? 'Complete' : stage?.replace(/_/g, ' ') || 'Queued'}
          </span>
          <span className="font-mono">{Math.round(progress ?? 0)}%</span>
        </div>
        <div className="h-2 rounded-full overflow-hidden" style={{ background: 'var(--surface-2)' }}>
          <div
            className="h-full rounded-full transition-all duration-500"
            style={{
              width: `${progress ?? 0}%`,
              background: status === 'failed'
                ? 'var(--danger)'
                : status === 'complete'
                  ? 'var(--success)'
                  : 'linear-gradient(90deg, var(--primary), #818cf8)',
            }}
          />
        </div>
      </div>

      {/* Stage steps */}
      <div className="grid grid-cols-4 sm:grid-cols-7 gap-2">
        {STAGES.map((s, i) => {
          const done    = i < currentIdx || status === 'complete';
          const active  = i === currentIdx && status === 'analyzing';
          const failed  = status === 'failed' && i === currentIdx;
          const Icon    = s.icon;

          return (
            <div key={s.key} className="flex flex-col items-center gap-1.5">
              <div
                className={clsx(
                  'w-8 h-8 rounded-xl flex items-center justify-center transition-all duration-300',
                  done    && 'glow-success',
                  active  && 'glow-primary',
                  failed  && 'glow-danger',
                )}
                style={{
                  background: done   ? 'var(--success-dim)'
                    : active  ? 'var(--primary-dim)'
                    : failed  ? 'var(--danger-dim)'
                    : 'var(--surface-2)',
                  border: `1px solid ${
                    done   ? 'rgba(16,185,129,0.3)'
                    : active  ? 'rgba(99,102,241,0.3)'
                    : failed  ? 'rgba(239,68,68,0.3)'
                    : 'var(--border)'
                  }`,
                }}
              >
                <Icon
                  size={14}
                  style={{
                    color: done ? 'var(--success)' : active ? 'var(--primary)' : failed ? 'var(--danger)' : 'var(--muted)',
                  }}
                  className={active ? 'animate-pulse' : ''}
                />
              </div>
              <span className="text-[10px] text-center leading-tight hidden sm:block" style={{ color: done || active ? 'var(--text)' : 'var(--muted)' }}>
                {s.label}
              </span>
            </div>
          );
        })}
      </div>

      {/* Error detail */}
      {error && (
        <div className="p-3 rounded-xl text-xs" style={{ background: 'var(--danger-dim)', color: 'var(--danger)', border: '1px solid rgba(239,68,68,0.3)' }}>
          {error}
        </div>
      )}
    </div>
  );
}
