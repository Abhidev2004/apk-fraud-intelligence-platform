import { useState, useEffect, useRef } from 'react';
import { getAPKStatus } from '@/utils/api';

const POLL_INTERVAL = 2500;

export function useAPKAnalysis(sha256) {
  const [status, setStatus] = useState(null);
  const [progress, setProgress] = useState(0);
  const [stage, setStage] = useState('');
  const [error, setError] = useState(null);
  const [done, setDone] = useState(false);
  const timerRef = useRef(null);

  useEffect(() => {
    if (!sha256) return;
    setDone(false);
    setError(null);

    const poll = async () => {
      try {
        const res = await getAPKStatus(sha256);
        const d = res.data?.data || res.data;
        setStatus(d.status);
        setProgress(d.progress_pct ?? 0);
        setStage(d.current_stage ?? '');

        if (d.status === 'complete' || d.status === 'failed') {
          setDone(true);
          return;
        }
        timerRef.current = setTimeout(poll, POLL_INTERVAL);
      } catch (err) {
        setError(err.message);
        timerRef.current = setTimeout(poll, 5000); // slower retry on error
      }
    };

    poll();
    return () => clearTimeout(timerRef.current);
  }, [sha256]);

  return { status, progress, stage, error, done };
}
