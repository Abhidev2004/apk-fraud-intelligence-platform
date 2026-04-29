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

const THEMES = [
  { id: 'dark',      icon: '🌑', label: 'Dark',      desc: 'Indigo on charcoal'  },
  { id: 'night',     icon: '🌙', label: 'Night',     desc: 'Deep navy blue'      },
  { id: 'dracula',   icon: '🧛', label: 'Dracula',   desc: 'Official Dracula'    },
  { id: 'cyberpunk', icon: '⚡', label: 'Cyberpunk', desc: 'Yellow on black'     },
  { id: 'synthwave', icon: '🎹', label: 'Synthwave', desc: 'Hot pink on purple'  },
  { id: 'luxury',    icon: '✨', label: 'Luxury',    desc: 'Gold on jet black'   },
  { id: 'business',  icon: '📊', label: 'Business',  desc: 'Emerald on dark'     },
  { id: 'light',     icon: '☀️', label: 'Light',     desc: 'Clean white'         },
];

export default function TopBar({ alertCount = 0, theme, switchTheme }) {
  const { pathname } = useRouter();
  const title = PAGE_TITLES[pathname] ?? 'Suraksha';
  const [showPicker, setShowPicker] = useState(false);
  const [isSimulating, setIsSimulating] = useState(false);
  const pickerRef = useRef(null);

  const currentTheme = THEMES.find(t => t.id === theme) ?? THEMES[0];

  useEffect(() => {
    const handler = (e) => {
      if (pickerRef.current && !pickerRef.current.contains(e.target)) {
        setShowPicker(false);
      }
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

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
        <div className="relative" ref={pickerRef}>
          <button
            onClick={() => setShowPicker(v => !v)}
            className="flex items-center gap-1.5 h-8 px-2.5 rounded-lg text-[12px] font-medium transition-all"
            style={{
              background: showPicker ? 'var(--primary-dim)' : 'var(--surface)',
              border: '1px solid var(--border-strong)',
              color: showPicker ? 'var(--primary)' : 'var(--text-2)',
            }}
            title="Switch theme"
          >
            <span className="leading-none">{currentTheme.icon}</span>
            <span className="hidden sm:inline">{currentTheme.label}</span>
            <ChevronDown
              size={11}
              strokeWidth={2.5}
              style={{
                transform: showPicker ? 'rotate(180deg)' : 'none',
                transition: 'transform 0.18s ease',
              }}
            />
          </button>

          {showPicker && (
            <div
              className="absolute right-0 top-[42px] z-50 rounded-xl p-1 w-[210px] shadow-2xl"
              style={{
                background: 'var(--surface)',
                border: '1px solid var(--border-strong)',
                boxShadow: '0 16px 48px rgba(0,0,0,0.35)',
              }}
            >
              <p className="label-xs px-3 py-2 opacity-60">Appearance</p>
              {THEMES.map(t => {
                const isActive = t.id === theme;
                return (
                  <button
                    key={t.id}
                    onClick={() => { switchTheme?.(t.id); setShowPicker(false); }}
                    className="flex items-center gap-2.5 w-full px-3 py-2 rounded-lg text-left transition-colors"
                    style={{
                      background: isActive ? 'var(--primary-dim)' : 'transparent',
                      color: 'var(--text)',
                    }}
                    onMouseEnter={e => { if (!isActive) e.currentTarget.style.background = 'var(--bg)'; }}
                    onMouseLeave={e => { if (!isActive) e.currentTarget.style.background = 'transparent'; }}
                  >
                    <span className="text-base w-5 text-center leading-none flex-shrink-0">
                      {t.icon}
                    </span>
                    <div className="flex-1 min-w-0">
                      <p
                        className="text-[13px] font-medium leading-none"
                        style={{ color: isActive ? 'var(--primary)' : 'var(--text)' }}
                      >
                        {t.label}
                      </p>
                      <p className="text-[11px] mt-0.5" style={{ color: 'var(--text-2)' }}>
                        {t.desc}
                      </p>
                    </div>
                    {isActive && (
                      <Check
                        size={14}
                        strokeWidth={2.5}
                        style={{ color: 'var(--primary)', flexShrink: 0 }}
                      />
                    )}
                  </button>
                );
              })}
            </div>
          )}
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
