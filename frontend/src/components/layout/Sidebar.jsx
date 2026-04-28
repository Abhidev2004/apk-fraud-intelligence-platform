import { useRouter } from 'next/router';
import Link from 'next/link';
import {
  LayoutDashboard, ScanSearch, BarChart3, Network,
  Bell, Shield, Settings, Zap, ChevronLeft, ChevronRight, Radio,
} from 'lucide-react';

const NAV_ITEMS = [
  { href: '/',              label: 'Dashboard',     icon: LayoutDashboard },
  { href: '/analyze',       label: 'Analyze APK',   icon: ScanSearch      },
  { href: '/campaigns',     label: 'Campaigns',     icon: BarChart3       },
  { href: '/graph',         label: 'Fraud Graph',   icon: Network         },
  { href: '/alerts',        label: 'Alerts',        icon: Bell            },
  { href: '/golden-master', label: 'Golden Master', icon: Shield, section: 'Config' },
  { href: '/settings',      label: 'Settings',      icon: Settings        },
];

export default function Sidebar({ collapsed, onToggle }) {
  const { pathname } = useRouter();
  let lastSection = null;

  return (
    <aside
      className={`sidebar-root flex flex-col h-full transition-all duration-300 ease-in-out ${
        collapsed ? 'w-[60px]' : 'w-[220px]'
      }`}
    >
      {/* ── Logo ── */}
      <div
        className={`flex items-center gap-3 border-b py-[18px] flex-shrink-0 ${
          collapsed ? 'px-4 justify-center' : 'px-5'
        }`}
        style={{ borderColor: 'rgba(255,255,255,0.06)' }}
      >
        <div
          className="w-7 h-7 rounded-lg flex items-center justify-center flex-shrink-0"
          style={{
            background: 'var(--primary)',
            boxShadow: '0 2px 10px var(--primary-glow)',
          }}
        >
          <Zap size={14} color="#fff" strokeWidth={2.5} />
        </div>
        {!collapsed && (
          <div className="overflow-hidden">
            <p className="text-[13px] font-bold leading-none text-white tracking-tight">
              Suraksha
            </p>
            <p
              className="text-[10px] font-semibold tracking-widest uppercase mt-1"
              style={{ color: 'rgba(255,255,255,0.3)' }}
            >
              Threat Intel
            </p>
          </div>
        )}
      </div>

      {/* ── Nav ── */}
      <nav className={`flex-1 py-3 flex flex-col overflow-y-auto ${collapsed ? 'px-2 gap-0.5' : 'px-2 gap-0.5'}`}>
        {NAV_ITEMS.map(({ href, label, icon: Icon, section }) => {
          const isActive = pathname === href || (href !== '/' && pathname.startsWith(href));
          const showSection = section && section !== lastSection;
          if (section) lastSection = section;

          return (
            <div key={href}>
              {showSection && !collapsed && (
                <p
                  className="px-3 pt-4 pb-1"
                  style={{
                    fontSize: '9px',
                    fontWeight: 700,
                    letterSpacing: '0.12em',
                    textTransform: 'uppercase',
                    color: 'rgba(255,255,255,0.2)',
                  }}
                >
                  {section}
                </p>
              )}
              <Link href={href}>
                <span
                  className={`nav-item flex items-center gap-2.5 px-3 py-2 cursor-pointer ${
                    collapsed ? 'justify-center' : ''
                  } ${isActive ? 'active' : ''}`}
                  title={collapsed ? label : undefined}
                >
                  <Icon
                    size={16}
                    strokeWidth={isActive ? 2.5 : 1.8}
                    style={{
                      color: isActive ? 'var(--primary)' : 'rgba(255,255,255,0.42)',
                      flexShrink: 0,
                      transition: 'color 0.14s',
                    }}
                  />
                  {!collapsed && (
                    <span
                      className="text-[13px] truncate leading-none"
                      style={{
                        color: isActive ? '#fff' : 'rgba(255,255,255,0.55)',
                        fontWeight: isActive ? 600 : 450,
                        transition: 'color 0.14s',
                      }}
                    >
                      {label}
                    </span>
                  )}
                  {!collapsed && isActive && (
                    <span
                      className="ml-auto w-1.5 h-1.5 rounded-full flex-shrink-0"
                      style={{
                        background: 'var(--primary)',
                        boxShadow: '0 0 6px var(--primary)',
                      }}
                    />
                  )}
                </span>
              </Link>
            </div>
          );
        })}
      </nav>

      {/* ── Footer ── */}
      <div
        className={`border-t flex items-center gap-2 flex-shrink-0 ${
          collapsed ? 'p-3 justify-center' : 'px-4 py-3 justify-between'
        }`}
        style={{ borderColor: 'rgba(255,255,255,0.06)' }}
      >
        {!collapsed && (
          <div className="flex items-center gap-2 min-w-0">
            <Radio size={10} style={{ color: 'var(--success)', flexShrink: 0 }} />
            <span className="text-[11px] truncate" style={{ color: 'rgba(255,255,255,0.28)' }}>
              Live monitoring
            </span>
            <span
              className="pulse-dot w-1.5 h-1.5 rounded-full flex-shrink-0"
              style={{ background: 'var(--success)' }}
            />
          </div>
        )}
        <button
          onClick={onToggle}
          className="w-6 h-6 rounded-md flex items-center justify-center flex-shrink-0 transition-colors"
          style={{ color: 'rgba(255,255,255,0.28)' }}
          onMouseEnter={e => e.currentTarget.style.background = 'rgba(255,255,255,0.08)'}
          onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
        >
          {collapsed ? <ChevronRight size={12} /> : <ChevronLeft size={12} />}
        </button>
      </div>
    </aside>
  );
}
