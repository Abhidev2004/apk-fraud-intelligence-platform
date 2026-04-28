import Layout from '@/components/layout/Layout';
import { Card } from '@/components/ui';
import { Settings } from 'lucide-react';

export default function SettingsPage() {
  return (
    <Layout>
      <Card className="flex flex-col items-center py-16 gap-4 text-center">
        <span className="w-16 h-16 rounded-2xl flex items-center justify-center" style={{ background: 'rgba(100,116,139,0.15)' }}>
          <Settings size={32} style={{ color: 'var(--muted)' }} />
        </span>
        <h2 className="text-xl font-bold" style={{ color: 'var(--text)' }}>Settings</h2>
        <p className="text-sm" style={{ color: 'var(--muted)' }}>API keys, thresholds, notification preferences, and team management.</p>
        <p className="text-xs px-3 py-1.5 rounded-full" style={{ background: 'rgba(100,116,139,0.15)', color: 'var(--muted)' }}>Coming soon</p>
      </Card>
    </Layout>
  );
}
