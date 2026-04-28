import { useEffect, useRef, useCallback } from 'react';

const WS_BASE = process.env.NEXT_PUBLIC_WS_URL || 'ws://localhost:8001';

export function useWebSocket(path, onMessage, enabled = true) {
  const ws = useRef(null);
  const reconnectTimer = useRef(null);
  const mountedRef = useRef(true);

  const connect = useCallback(() => {
    if (!enabled || !mountedRef.current) return;

    try {
      ws.current = new WebSocket(`${WS_BASE}${path}`);

      ws.current.onopen = () => {
        console.debug('[WS] Connected:', path);
      };

      ws.current.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          onMessage(data);
        } catch {
          onMessage(event.data);
        }
      };

      ws.current.onclose = () => {
        if (!mountedRef.current) return;
        // Reconnect after 3s
        reconnectTimer.current = setTimeout(connect, 3000);
      };

      ws.current.onerror = () => {
        ws.current?.close();
      };
    } catch (err) {
      console.warn('[WS] Connection failed:', err);
      reconnectTimer.current = setTimeout(connect, 5000);
    }
  }, [path, onMessage, enabled]);

  useEffect(() => {
    mountedRef.current = true;
    if (enabled) connect();
    return () => {
      mountedRef.current = false;
      clearTimeout(reconnectTimer.current);
      ws.current?.close();
    };
  }, [connect, enabled]);

  const send = useCallback((data) => {
    if (ws.current?.readyState === WebSocket.OPEN) {
      ws.current.send(JSON.stringify(data));
    }
  }, []);

  return { send };
}
