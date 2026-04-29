import { useEffect } from 'react';
import Head from 'next/head';
import Layout from '@/components/layout/Layout';

export default function LandingPage({ alertCount, theme, switchTheme, themes }) {
  useEffect(() => {
    // Add simple intersection observer if needed for scroll animations
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add('opacity-100', 'translate-y-0');
            entry.target.classList.remove('opacity-0', 'translate-y-5');
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.05 }
    );

    document.querySelectorAll('.animate-on-scroll').forEach((el) => {
      observer.observe(el);
    });

    return () => observer.disconnect();
  }, []);

  return (
    <Layout alertCount={alertCount} theme={theme} switchTheme={switchTheme} themes={themes}>
      <Head>
        <title>APK Fraud Detection - Intelligence Platform</title>
      </Head>

      <div className="w-full flex flex-col items-center justify-center min-h-[calc(100vh-120px)] overflow-x-hidden">
        
        {/* Intro text */}
        <div className="text-center max-w-2xl mx-auto mb-12 animate-on-scroll opacity-0 translate-y-5 transition-all duration-700 ease-out">
          <h1 className="text-4xl md:text-5xl font-bold tracking-tight text-base-content mb-4">
            Securing the Mobile Frontier
          </h1>
          <p className="text-lg text-base-content/70">
            Advanced malware detection, brand impersonation analytics, and real-time threat intelligence.
          </p>
        </div>

        {/* Hero Component Redesigned */}
        <div
          id="hero-component-root"
          className="relative overflow-hidden rounded-2xl shadow-2xl animate-on-scroll opacity-0 translate-y-5 transition-all duration-700 delay-150 ease-out border border-base-300"
          style={{
            width: '100%',
            maxWidth: '741px',
            height: '658px',
            background: 'linear-gradient(to bottom, var(--fallback-b2,oklch(var(--b2)/1)), var(--fallback-b3,oklch(var(--b3)/1)))',
          }}
        >
          {/* Custom animations scoped to this component */}
          <style dangerouslySetInnerHTML={{__html: `
            @keyframes mote-float {
              0% { transform: translateY(0) translateX(0); opacity: 0; }
              20% { opacity: 1; }
              80% { opacity: 1; }
              100% { transform: translateY(-650px) translateX(var(--dx)); opacity: 0; }
            }
            .mote-animation {
              animation: mote-float linear infinite;
            }
            .viewfinder::before, .viewfinder::after {
              content: '';
              position: absolute;
              background: var(--fallback-bc,oklch(var(--bc)/1));
            }
            .viewfinder.tl::before { top: 0; left: 0; width: 1px; height: 26px; }
            .viewfinder.tl::after { top: 0; left: 0; width: 26px; height: 1px; }
            .viewfinder.tr::before { top: 0; right: 0; width: 1px; height: 26px; }
            .viewfinder.tr::after { top: 0; right: 0; width: 26px; height: 1px; }
            .viewfinder.bl::before { bottom: 0; left: 0; width: 1px; height: 26px; }
            .viewfinder.bl::after { bottom: 0; left: 0; width: 26px; height: 1px; }
            .viewfinder.br::before { bottom: 0; right: 0; width: 1px; height: 26px; }
            .viewfinder.br::after { bottom: 0; right: 0; width: 26px; height: 1px; }
          `}} />

          {/* Viewfinders */}
          <span className="viewfinder tl absolute z-10" style={{ top: 20, left: 20, width: 26, height: 26 }}></span>
          <span className="viewfinder tr absolute z-10" style={{ top: 20, right: 20, width: 26, height: 26 }}></span>
          <span className="viewfinder bl absolute z-10" style={{ bottom: 20, left: 20, width: 26, height: 26 }}></span>
          <span className="viewfinder br absolute z-10" style={{ bottom: 20, right: 20, width: 26, height: 26 }}></span>

          <div className="stage absolute inset-0 w-full h-full">
            {/* Grid Background */}
            <div
              className="grid-bg absolute inset-0 w-full h-full opacity-30"
              style={{
                background: `linear-gradient(to right, var(--fallback-bc,oklch(var(--bc)/0.1)) 1px, transparent 1px) 0 0 / 48px 48px repeat, 
                             linear-gradient(var(--fallback-bc,oklch(var(--bc)/0.1)) 1px, transparent 1px) 0 0 / 48px 48px repeat`
              }}
            ></div>

            {/* Bulb */}
            <div
              className="bulb absolute z-[6] rounded-sm shadow-lg shadow-primary/20"
              style={{ top: -6, left: 370.925, width: 30, height: 8, background: 'var(--fallback-bc,oklch(var(--bc)/1))' }}
            ></div>

            {/* Spotlight */}
            <div className="spotlight absolute z-[3]" style={{ top: -52.6, left: 370.9, width: 440, height: 723.9 }}>
              <div
                className="cone absolute left-1/2 -translate-x-1/2 w-full h-full opacity-70"
                style={{ background: 'linear-gradient(to bottom, var(--fallback-p,oklch(var(--p)/0.4)) 0%, var(--fallback-p,oklch(var(--p)/0.1)) 40%, transparent 100%)' }}
              ></div>
              <div
                className="cone inner absolute left-1/2 -translate-x-1/2 w-full h-full opacity-50"
                style={{ background: 'linear-gradient(to bottom, var(--fallback-s,oklch(var(--s)/0.6)) 0%, transparent 80%)' }}
              ></div>
            </div>

            {/* Floor Light */}
            <div
              className="floor-light absolute z-[2] opacity-80"
              style={{
                inset: '495.9px 10.9px 92.1px 370.9px',
                width: 360, height: 70,
                background: 'radial-gradient(ellipse at center, var(--fallback-p,oklch(var(--p)/0.5)) 0%, transparent 75%)'
              }}
            ></div>

            {/* Floor Line */}
            <div
              className="floor-line absolute z-[3] opacity-30"
              style={{
                inset: '571.55px 60px 85.55px', width: 621.85, height: 1,
                background: 'linear-gradient(90deg, transparent, var(--fallback-bc,oklch(var(--bc)/1)) 20%, var(--fallback-bc,oklch(var(--bc)/1)) 80%, transparent)'
              }}
            ></div>

            {/* Dust Particles */}
            <div className="dust absolute inset-0 z-[4]">
              {[
                { l: 267, dx: 18, dur: 20, del: -7, op: 0.9 },
                { l: 436, dx: -26, dur: 10, del: -15, op: 0.8 },
                { l: 371, dx: 27, dur: 13, del: -0.1, op: 0.9 },
                { l: 501, dx: -7, dur: 21, del: -2, op: 0.2 },
                { l: 434, dx: 9, dur: 13, del: -3, op: 0.7 },
                { l: 242, dx: 39, dur: 21, del: -18, op: 0.8 },
                { l: 338, dx: -3, dur: 10, del: -2.7, op: 0.6 },
                { l: 500, dx: 36, dur: 8, del: -16, op: 0.3 }
              ].map((p, i) => (
                <span
                  key={i}
                  className="mote-animation absolute rounded-full bg-primary"
                  style={{
                    left: p.l, bottom: 0, width: 2.5, height: 2.5,
                    boxShadow: '0 0 4px var(--fallback-p,oklch(var(--p)/0.8))',
                    '--dx': `${p.dx}px`,
                    animationDuration: `${p.dur}s`,
                    animationDelay: `${p.del}s`,
                    opacity: p.op
                  }}
                ></span>
              ))}
            </div>

            {/* Background Figures */}
            {[
              { inset: '362.5px 582.5px 85.5px 59.3px', w: 100, h: 210, op: 0.12 },
              { inset: '402.5px 513.5px 85.5px 148.4px', w: 80, h: 170, op: 0.08 },
              { inset: '362.5px 59.3px 85.5px 582.5px', w: 100, h: 210, op: 0.12 },
              { inset: '402.5px 148.4px 85.5px 513.5px', w: 80, h: 170, op: 0.08 },
            ].map((f, i) => (
              <div key={i} className="bg-figure absolute z-[1]" style={{ inset: f.inset, width: f.w, height: f.h, opacity: f.op }}>
                <svg viewBox="0 0 180 380" preserveAspectRatio="xMidYMax meet" className="w-full h-full" fill="var(--fallback-bc,oklch(var(--bc)/1))">
                  <polygon points="74,30 106,30 114,72 66,72"></polygon>
                  <polygon points="82,72 98,72 98,88 82,88"></polygon>
                  <polygon points="48,94 132,94 148,148 152,232 28,232 32,148"></polygon>
                  <polygon points="28,148 48,140 52,240 34,246"></polygon>
                  <polygon points="152,148 132,140 128,240 146,246"></polygon>
                  <polygon points="52,232 88,232 84,370 58,370"></polygon>
                  <polygon points="92,232 128,232 122,370 96,370"></polygon>
                </svg>
              </div>
            ))}

            {/* Central Figure Shadow */}
            <div
              className="figure-shadow absolute z-[4]"
              style={{
                inset: '551.1px 150.9px 78.9px 370.9px', width: 220, height: 28,
                background: 'radial-gradient(ellipse at center, var(--fallback-bc,oklch(var(--bc)/0.3)) 0%, transparent 70%)'
              }}
            ></div>

            {/* Main Figure */}
            <div className="figure absolute z-[5]" style={{ inset: '192.5px 190.9px 85.5px 370.9px', width: 180, height: 380 }}>
              <svg viewBox="0 0 180 380" preserveAspectRatio="xMidYMax meet" className="w-full h-full">
                <defs>
                  <linearGradient id="figGrad" x1="0" x2="0" y1="0" y2="1">
                    <stop offset="0%" stopColor="var(--fallback-bc,oklch(var(--bc)/1))"></stop>
                    <stop offset="65%" stopColor="var(--fallback-bc,oklch(var(--bc)/0.8))"></stop>
                    <stop offset="100%" stopColor="var(--fallback-b2,oklch(var(--b2)/1))"></stop>
                  </linearGradient>
                  <linearGradient id="rimGrad" x1="0" x2="1" y1="0" y2="0">
                    <stop offset="0%" stopColor="transparent"></stop>
                    <stop offset="50%" stopColor="var(--fallback-p,oklch(var(--p)/0.6))"></stop>
                    <stop offset="100%" stopColor="transparent"></stop>
                  </linearGradient>
                </defs>
                <polygon points="74,30 106,30 114,72 66,72" fill="url(#figGrad)"></polygon>
                <polygon points="82,72 98,72 98,88 82,88" fill="url(#figGrad)"></polygon>
                <polygon points="48,94 132,94 148,148 152,232 28,232 32,148" fill="url(#figGrad)"></polygon>
                <line x1="90" y1="94" x2="90" y2="232" stroke="var(--fallback-b1,oklch(var(--b1)/1))" strokeWidth="1"></line>
                <polygon points="28,148 48,140 52,240 34,246" fill="url(#figGrad)"></polygon>
                <polygon points="152,148 132,140 128,240 146,246" fill="url(#figGrad)"></polygon>
                <polygon points="52,232 88,232 84,370 58,370" fill="url(#figGrad)"></polygon>
                <polygon points="92,232 128,232 122,370 96,370" fill="url(#figGrad)"></polygon>
                {/* Holster/Badge Item */}
                <rect x="138" y="236" width="26" height="20" fill="var(--fallback-b1,oklch(var(--b1)/1))"></rect>
                <rect x="148" y="228" width="6" height="8" fill="var(--fallback-b1,oklch(var(--b1)/1))"></rect>
                {/* Rim Light effects */}
                <polygon points="74,30 106,30 108,36 72,36" fill="url(#rimGrad)"></polygon>
                <polygon points="48,94 132,94 130,102 50,102" fill="url(#rimGrad)" opacity="0.7"></polygon>
              </svg>
            </div>

            {/* ID Card */}
            <div
              className="id-card absolute z-[8] flex flex-col justify-between p-4 bg-base-100/80 backdrop-blur-md border border-base-content/20 shadow-2xl font-mono text-[10px] uppercase tracking-[0.15em] leading-snug rounded-sm"
              style={{
                inset: '395.7px 48px 144.7px 433.7px', width: 260, height: 118,
              }}
            >
              <div className="flex justify-between gap-6">
                <span className="text-base-content/60 font-semibold">Dept</span>
                <span className="text-base-content font-bold">Threat Intel</span>
              </div>
              <div className="flex justify-between gap-6">
                <span className="text-base-content/60 font-semibold">Status</span>
                <span className="text-success font-bold">Active Shield</span>
              </div>
              <div className="flex justify-between gap-6">
                <span className="text-base-content/60 font-semibold">Targets</span>
                <span className="text-base-content font-bold text-right">14 Active Campaigns</span>
              </div>
              <div className="flex justify-between gap-6 mt-1 items-end">
                <span className="text-base-content/60 font-semibold">Severity</span>
                <div className="flex items-center gap-2">
                  <span className="text-error font-bold">CRITICAL</span>
                  <div className="flex gap-[2px]">
                    <i className="w-1.5 h-2.5 bg-error"></i>
                    <i className="w-1.5 h-2.5 bg-error"></i>
                    <i className="w-1.5 h-2.5 bg-error"></i>
                    <i className="w-1.5 h-2.5 bg-error"></i>
                    <i className="w-1.5 h-2.5 bg-base-content/20"></i>
                  </div>
                </div>
              </div>
            </div>

          </div>
        </div>

        {/* CTA Section */}
        <div className="mt-12 text-center animate-on-scroll opacity-0 translate-y-5 transition-all duration-700 delay-300 ease-out">
          <button className="btn btn-primary px-8">View Live Dashboard</button>
        </div>

      </div>
    </Layout>
  );
}
