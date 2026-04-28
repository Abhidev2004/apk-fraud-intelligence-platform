// Animated circular SVG risk score gauge
import { RISK_COLORS } from '@/utils/colors';

const SIZE     = 160;
const STROKE   = 14;
const R        = (SIZE - STROKE) / 2;
const CIRC     = 2 * Math.PI * R;        // full circumference ≈ 452
const ARC_FRAC = 0.75;                   // 270° arc
const ARC_LEN  = CIRC * ARC_FRAC;       // visible arc length

export default function RiskGauge({ score = 0, level = 'UNKNOWN', size = SIZE }) {
  const clampedScore = Math.min(100, Math.max(0, score));
  const c = RISK_COLORS[level?.toUpperCase()] || RISK_COLORS.UNKNOWN;

  // How much of the arc to fill
  const filled  = ARC_LEN * (clampedScore / 100);
  const offset  = ARC_LEN - filled;      // remaining empty arc
  const gap     = CIRC - ARC_LEN;        // hidden portion (bottom)

  // Rotate so arc starts at ~-225° (bottom-left) and ends at bottom-right
  const rotation = 135;

  const scale = size / SIZE;

  return (
    <div className="flex flex-col items-center gap-3">
      <div style={{ width: size, height: size }}>
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${SIZE} ${SIZE}`}
          style={{ transform: `rotate(${rotation}deg)` }}
        >
          {/* Track (empty arc) */}
          <circle
            cx={SIZE / 2}
            cy={SIZE / 2}
            r={R}
            fill="none"
            stroke="var(--surface-2)"
            strokeWidth={STROKE}
            strokeDasharray={`${ARC_LEN} ${gap}`}
            strokeLinecap="round"
          />

          {/* Glow under fill */}
          <circle
            cx={SIZE / 2}
            cy={SIZE / 2}
            r={R}
            fill="none"
            stroke={c.glow}
            strokeWidth={STROKE + 6}
            strokeDasharray={`${filled} ${CIRC - filled}`}
            strokeLinecap="round"
            opacity="0.15"
            className="gauge-arc"
            style={{ strokeDashoffset: offset }}
          />

          {/* Filled arc */}
          <circle
            cx={SIZE / 2}
            cy={SIZE / 2}
            r={R}
            fill="none"
            stroke={c.text}
            strokeWidth={STROKE}
            strokeDasharray={`${filled} ${CIRC - filled}`}
            strokeLinecap="round"
            className="gauge-arc"
            style={{ strokeDashoffset: ARC_LEN - filled }}
          />
        </svg>

        {/* Center text — overlay */}
        <div
          className="flex flex-col items-center justify-center"
          style={{
            marginTop: -(size),
            height: size,
            position: 'relative',
          }}
        >
          <span className="text-4xl font-extrabold font-mono leading-none" style={{ color: c.text }}>
            {Math.round(clampedScore)}
          </span>
          <span className="text-xs font-medium mt-1" style={{ color: 'var(--muted)' }}>/ 100</span>
        </div>
      </div>

      {/* Level badge */}
      <span
        className="px-3 py-1 rounded-full text-xs font-bold uppercase tracking-widest"
        style={{ background: c.bg, color: c.text, border: `1px solid ${c.border}` }}
      >
        {level}
      </span>
    </div>
  );
}
