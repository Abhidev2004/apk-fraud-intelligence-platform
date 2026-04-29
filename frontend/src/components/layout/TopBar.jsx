import { useRouter } from 'next/router';
import Link from 'next/link';
import { Bell, Search, ChevronDown, Check, Play } from 'lucide-react';
import { useState, useRef, useEffect } from 'react';
import { simulateCampaign } from '@/utils/api';

const PAGE_TITLES = {
  '/':              'Dashboard',
  '/analyze':       'Analyze APK',
  '/campaigns':     'Campaigns',
  '/graph':         'Fraud Graph',
  '/alerts':        'Alerts',
  '/golden-master': 'Golden Master',
  '/settings':      'Settings',
};



export default function TopBar({ alertCount = 0, theme, switchTheme, themes }) {
  const { pathname } = useRouter();
  const title = PAGE_TITLES[pathname] ?? 'Suraksha';
  const [isSimulating, setIsSimulating] = useState(false);

  return (
    <header
      className="topbar h-14 flex items-center justify-between px-6 flex-shrink-0"
    >
      {/* Left — page title */}
      <h1 className="text-[15px] font-semibold tracking-tight" style={{ color: 'var(--text)' }}>
        {title}
      </h1>

      {/* Right — controls */}
      <div className="flex items-center gap-2">

        {/* Search chip */}
        <div
          className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-lg cursor-pointer transition-colors"
          style={{
            background: 'var(--surface)',
            border: '1px solid var(--border-strong)',
            color: 'var(--text-2)',
            fontSize: '12px',
          }}
        >
          <Search size={12} strokeWidth={2} />
          <span>Search APKs…</span>
          <kbd
            className="ml-2 px-1.5 py-px rounded font-mono text-[10px]"
            style={{
              background: 'var(--bg)',
              color: 'var(--text-2)',
              border: '1px solid var(--border-strong)',
            }}
          >
            ⌘K
          </kbd>
        </div>

        {/* Simulate Campaign Button */}
        <button
          onClick={async () => {
            if (isSimulating) return;
            setIsSimulating(true);
            try {
              await simulateCampaign();
            } catch(e) {
              console.error(e);
            } finally {
              // 15 iterations * 1.5s = 22.5s simulation time
              setTimeout(() => setIsSimulating(false), 23000); 
            }
          }}
          className="flex items-center gap-1.5 h-8 px-3 rounded-lg text-[12px] font-bold transition-all shadow-md"
          style={{
            background: isSimulating ? 'var(--surface-2)' : 'var(--primary)',
            color: isSimulating ? 'var(--muted)' : '#ffffff',
            cursor: isSimulating ? 'wait' : 'pointer',
            border: isSimulating ? '1px solid var(--border)' : 'none',
          }}
          title="Run Real-Time Simulation"
        >
          <Play size={12} fill="currentColor" />
          <span className="hidden sm:inline tracking-wide">{isSimulating ? 'SIMULATING...' : 'SIMULATE CAMPAIGN'}</span>
        </button>

        {/* Theme picker */}
        <div className="relative">
          <select
            className="select select-bordered select-sm w-36 font-medium capitalize"
            value={theme}
            onChange={(e) => switchTheme?.(e.target.value)}
            aria-label="Select UI theme"
            style={{
              background: 'var(--surface)',
              borderColor: 'var(--border-strong)',
              color: 'var(--text)',
            }}
          >
            {(themes || []).map(t => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </div>

        {/* Alerts bell */}
        <Link href="/alerts">
          <button
            className="w-8 h-8 rounded-lg flex items-center justify-center relative transition-colors"
            style={{
              background: 'var(--surface)',
              border: '1px solid var(--border-strong)',
              color: alertCount > 0 ? 'var(--danger)' : 'var(--text-2)',
            }}
            title="Alerts"
          >
            <Bell size={14} strokeWidth={alertCount > 0 ? 2.5 : 1.8} />
            {alertCount > 0 && (
              <span
                className="absolute -top-1.5 -right-1.5 min-w-[16px] h-4 px-1 rounded-full text-[9px] font-bold flex items-center justify-center"
                style={{ background: 'var(--danger)', color: '#fff' }}
              >
                {alertCount > 9 ? '9+' : alertCount}
              </span>
            )}
          </button>
        </Link>

        {/* Avatar */}
        <div
          className="w-8 h-8 rounded-lg flex items-center justify-center text-[11px] font-bold cursor-pointer select-none"
          style={{
            background: 'var(--primary)',
            color: '#fff',
          }}
          title="Account"
        >
          AN
        </div>
      </div>
    </header>
  );
}
