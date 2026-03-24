import React, { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import StatsCards from '../components/Dashboard/StatsCards';
import TrafficChart from '../components/Dashboard/TrafficChart';
import ThreatTimeline from '../components/Dashboard/ThreatTimeline';
import GeoMap from '../components/Dashboard/GeoMap';
import LiveTraffic from '../components/Dashboard/LiveTraffic';
import ModelMetrics from '../components/Dashboard/ModelMetrics';
import Button from '../components/Common/Button';
import Loading from '../components/Common/Loading';
import { useTrafficStore } from '../stores/trafficStore';

export default function DashboardPage() {
  const dashboardStats = useTrafficStore((s) => s.dashboardStats);
  const fetchDashboardStats = useTrafficStore((s) => s.fetchDashboardStats);
  const [hours, setHours] = useState(24);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    fetchDashboardStats(hours);
    const interval = setInterval(() => fetchDashboardStats(hours), 30000);
    return () => clearInterval(interval);
  }, [fetchDashboardStats, hours]);

  const handleRefresh = async () => {
    setRefreshing(true);
    await fetchDashboardStats(hours);
    setRefreshing(false);
  };

  return (
    <div className="space-y-6">
      {/* Page header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Dashboard</h1>
          <p className="text-sm text-gray-500 mt-0.5">
            Network security overview and real-time monitoring
          </p>
        </div>
        <div className="flex items-center gap-3">
          <select
            value={hours}
            onChange={(e) => setHours(parseInt(e.target.value, 10))}
            className="input-field w-auto"
          >
            <option value={1}>Last 1 hour</option>
            <option value={6}>Last 6 hours</option>
            <option value={24}>Last 24 hours</option>
            <option value={48}>Last 48 hours</option>
            <option value={168}>Last 7 days</option>
          </select>
          <Button variant="secondary" onClick={handleRefresh} loading={refreshing}>
            <RefreshCw className="w-4 h-4" />
          </Button>
        </div>
      </div>

      {/* Stats cards */}
      <StatsCards stats={dashboardStats} />

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2">
          <TrafficChart data={dashboardStats?.traffic?.hourly_traffic || []} />
        </div>
        <ThreatTimeline threats={dashboardStats?.top_threats || []} />
      </div>

      {/* Second row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <GeoMap attacks={dashboardStats?.geo_attacks || []} />
        <LiveTraffic />
      </div>

      {/* Model metrics */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ModelMetrics metrics={dashboardStats?.model_metrics || []} />

        {/* Top talkers */}
        <div className="card">
          <h3 className="text-sm font-semibold text-gray-900 mb-4">Top Talkers</h3>
          <div className="space-y-2">
            {(dashboardStats?.top_talkers || []).length === 0 ? (
              <p className="text-sm text-gray-400 text-center py-4">No data available</p>
            ) : (
              dashboardStats.top_talkers.map((talker, idx) => (
                <div
                  key={talker.ip}
                  className="flex items-center justify-between p-2 bg-gray-50 rounded-lg"
                >
                  <div className="flex items-center gap-3">
                    <span className="w-6 h-6 rounded-full bg-brand-100 text-brand-700 flex items-center justify-center text-xs font-bold">
                      {idx + 1}
                    </span>
                    <span className="text-sm font-mono text-gray-900">{talker.ip}</span>
                  </div>
                  <div className="text-right">
                    <p className="text-sm font-medium text-gray-900">
                      {talker.packet_count?.toLocaleString()} pkts
                    </p>
                    {talker.threat_count > 0 && (
                      <p className="text-xs text-red-500">{talker.threat_count} threats</p>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
