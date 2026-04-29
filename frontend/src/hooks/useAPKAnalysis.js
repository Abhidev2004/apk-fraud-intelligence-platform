import { useState, useEffect, useRef } from 'react';
import { getAPKStatus } from '@/utils/api';

const POLL_INTERVAL  = 2500;
const MAX_POLL_MS    = 5 * 60 * 1000; // 5-minute hard timeout

export function useAPKAnalysis(sha256) {
  const [status,   setStatus]   = useState(null);
  const [progress, setProgress] = useState(0);
  const [stage,    setStage]    = useState('');
  const [error,    setError]    = useState(null);
  const [done,     setDone]     = useState(false);

  const timerRef    = useRef(null);
  const startedAtRef = useRef(null);

  useEffect(() => {
    if (!sha256) return;

    // Demo mode — sha256 starting with 'demo' returns instantly complete
    if (sha256.startsWith('demo')) {
      setStatus('complete');
      setProgress(100);
      setStage('done');
      setDone(true);
      return;
    }

    setDone(false);
    setError(null);
    setStatus(null);
    setProgress(0);
    setStage('');
    startedAtRef.current = Date.now();

    const poll = async () => {
      // Hard timeout: 5 minutes
      if (Date.now() - startedAtRef.current > MAX_POLL_MS) {
        setStatus('failed');
        setError('Analysis timed out — the backend worker may be unavailable. Use "Load demo" to preview results.');
        setDone(true);
        return;
      }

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
        // If the API is down, surface a helpful error and stop after a few retries
        const elapsed = Date.now() - startedAtRef.current;
        if (elapsed > 15_000) {
          // After 15s of API errors, give up and show the timeout message
          setStatus('failed');
          setError('Backend API unreachable. Use "Load demo" above to preview a sample analysis.');
          setDone(true);
          return;
        }
        setError(err.message);
        timerRef.current = setTimeout(poll, 5000); // slower retry on error
      }
    };

    poll();
    return () => clearTimeout(timerRef.current);
  }, [sha256]);

  return { status, progress, stage, error, done };
}
