import Layout from '@/components/layout/Layout';
import { Card } from '@/components/ui';
import { Shield } from 'lucide-react';

export default function GoldenMasterPage() {
  return (
    <Layout>
      <Card className="flex flex-col items-center py-16 gap-4 text-center">
        <span className="w-16 h-16 rounded-2xl flex items-center justify-center" style={{ background: 'var(--success-dim)' }}>
          <Shield size={32} style={{ color: 'var(--success)' }} />
        </span>
        <h2 className="text-xl font-bold" style={{ color: 'var(--text)' }}>Golden Master Registry</h2>
        <p className="text-sm" style={{ color: 'var(--muted)' }}>Trusted legitimate app signatures for false-positive suppression.</p>
        <p className="text-xs px-3 py-1.5 rounded-full" style={{ background: 'var(--success-dim)', color: 'var(--success)' }}>Coming in Stage 12.6</p>
      </Card>
    </Layout>
  );
}
