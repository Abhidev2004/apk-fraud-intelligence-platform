import '@/styles/globals.css';
import { useEffect, useState } from 'react';

const THEMES = [
  'dark',       // Linear-style indigo on near-black
  'night',      // Deep navy — same tokens
  'dracula',    // Official Dracula palette
  'cyberpunk',  // DaisyUI yellow on black
  'synthwave',  // Hot-pink retrowave
  'luxury',     // Gold on jet-black
  'business',   // Emerald on dark — CrowdStrike-like
  'light',      // Clean white — Stripe-like
];
const DEFAULT_THEME = 'dark';

export default function App({ Component, pageProps }) {
  const [theme, setTheme] = useState(DEFAULT_THEME);

  useEffect(() => {
    const saved = localStorage.getItem('theme') || DEFAULT_THEME;
    setTheme(saved);
    document.documentElement.setAttribute('data-theme', saved);
  }, []);

  const switchTheme = (t) => {
    setTheme(t);
    document.documentElement.setAttribute('data-theme', t);
    localStorage.setItem('theme', t);
  };

  return <Component {...pageProps} theme={theme} switchTheme={switchTheme} themes={THEMES} />;
}
