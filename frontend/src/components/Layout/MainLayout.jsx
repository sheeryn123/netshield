import React, { useEffect, useRef } from 'react';
import { Outlet } from 'react-router-dom';
import Sidebar from './Sidebar';
import Header from './Header';
import { useAuthStore } from '../../stores/authStore';
import { useTrafficStore } from '../../stores/trafficStore';
import { useAlertStore } from '../../stores/alertStore';

export default function MainLayout() {
  const initialize = useAuthStore((s) => s.initialize);
  const addLivePacket = useTrafficStore((s) => s.addLivePacket);
  const addRealtimeAlert = useAlertStore((s) => s.addRealtimeAlert);
  const wsRef = useRef(null);

  useEffect(() => {
    initialize();
  }, [initialize]);

  // WebSocket connection for real-time updates
  useEffect(() => {
    const token = localStorage.getItem('access_token');
    if (!token) return;

    const wsBase = import.meta.env.VITE_WS_URL || `ws://${window.location.host}`;
    const wsUrl = `${wsBase}/ws/traffic?token=${token}`;

    function connect() {
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        console.log('WebSocket connected');
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          if (msg.type === 'traffic_update') {
            addLivePacket(msg.data);
          } else if (msg.type === 'alert') {
            addRealtimeAlert(msg.data);
          }
        } catch (e) {
          // Ignore parse errors from keepalive messages
        }
      };

      ws.onclose = (event) => {
        if (event.code !== 1000) {
          // Reconnect after delay
          setTimeout(connect, 5000);
        }
      };

      ws.onerror = () => {
        ws.close();
      };
    }

    connect();

    return () => {
      if (wsRef.current) {
        wsRef.current.close(1000);
      }
    };
  }, [addLivePacket, addRealtimeAlert]);

  return (
    <div className="min-h-screen bg-gray-50">
      <Sidebar />
      <div className="ml-60">
        <Header />
        <main className="p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
