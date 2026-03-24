import React, { useEffect, useState } from 'react';
import { Bug, TrendingUp, TrendingDown, Minus } from 'lucide-react';
import Badge from '../components/Common/Badge';
import Loading from '../components/Common/Loading';
import { threatsApi } from '../api/threats';

export default function ThreatsPage() {
  const [events, setEvents] = useState([]);
  const [stats, setStats] = useState(null);
  const [intel, setIntel] = useState([]);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('events');
  const [hours, setHours] = useState(24);

  useEffect(() => {
    loadData();
  }, [hours]);

  const loadData = async () => {
    setLoading(true);
    try {
      const [eventsRes, statsRes, intelRes] = await Promise.all([
        threatsApi.getEvents({ limit: 100 }),
        threatsApi.getStats(hours),
        threatsApi.getIntel({ limit: 50 }),
      ]);
      setEvents(eventsRes.data);
      setStats(statsRes.data);
      setIntel(intelRes.data);
    } catch (error) {
      console.error('Failed to load threat data:', error);
    }
    setLoading(false);
  };

  const trendIcon = stats?.trend === 'increasing'
    ? <TrendingUp className="w-4 h-4 text-red-500" />
    : stats?.trend === 'decreasing'
    ? <TrendingDown className="w-4 h-4 text-green-500" />
    : <Minus className="w-4 h-4 text-gray-400" />;

  if (loading) return <Loading text="Loading threat data..." />;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Threat Analysis</h1>
          <p className="text-sm text-gray-500 mt-0.5">
            Threat events, intelligence, and trend analysis
          </p>
        </div>
        <select
          value={hours}
          onChange={(e) => setHours(parseInt(e.target.value, 10))}
          className="input-field w-auto"
        >
          <option value={1}>Last 1 hour</option>
          <option value={6}>Last 6 hours</option>
          <option value={24}>Last 24 hours</option>
          <option value={168}>Last 7 days</option>
        </select>
      </div>

      {/* Stats */}
      {stats && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div className="card">
            <p className="text-sm text-gray-500">Total Threats</p>
            <div className="flex items-center gap-2">
              <p className="text-2xl font-bold text-gray-900">{stats.total_threats}</p>
              {trendIcon}
            </div>
          </div>
          <div className="card">
            <p className="text-sm text-gray-500">Avg Confidence</p>
            <p className="text-2xl font-bold text-gray-900">
              {(stats.avg_confidence * 100).toFixed(1)}%
            </p>
          </div>
          <div className="card">
            <p className="text-sm text-gray-500">Unique Sources</p>
            <p className="text-2xl font-bold text-gray-900">{stats.top_sources?.length || 0}</p>
          </div>
          <div className="card">
            <p className="text-sm text-gray-500">Trend</p>
            <div className="flex items-center gap-2">
              <p className="text-2xl font-bold text-gray-900 capitalize">{stats.trend}</p>
              {trendIcon}
            </div>
          </div>
        </div>
      )}

      {/* Tabs */}
      <div className="flex gap-1 bg-gray-100 p-1 rounded-lg w-fit">
        {[
          { id: 'events', label: 'Events' },
          { id: 'intel', label: 'Threat Intel' },
          { id: 'sources', label: 'Top Sources' },
        ].map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={`px-4 py-2 text-sm font-medium rounded-md transition-colors ${
              activeTab === tab.id
                ? 'bg-white text-gray-900 shadow-sm'
                : 'text-gray-500 hover:text-gray-700'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Events */}
      {activeTab === 'events' && (
        <div className="card p-0">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-gray-50 border-b border-gray-200">
                  <th className="text-left px-4 py-3 font-medium text-gray-600">Time</th>
                  <th className="text-left px-4 py-3 font-medium text-gray-600">Type</th>
                  <th className="text-left px-4 py-3 font-medium text-gray-600">Source</th>
                  <th className="text-left px-4 py-3 font-medium text-gray-600">Target</th>
                  <th className="text-left px-4 py-3 font-medium text-gray-600">Confidence</th>
                </tr>
              </thead>
              <tbody>
                {events.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-center py-12 text-gray-400">
                      No threat events found
                    </td>
                  </tr>
                ) : (
                  events.map((event) => (
                    <tr key={event.id} className="border-b border-gray-100 hover:bg-gray-50">
                      <td className="px-4 py-2.5 text-xs text-gray-500">
                        {new Date(event.timestamp).toLocaleString()}
                      </td>
                      <td className="px-4 py-2.5">
                        <Badge color={event.threat_type}>{event.threat_type}</Badge>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs">{event.src_ip}</td>
                      <td className="px-4 py-2.5 font-mono text-xs">{event.dst_ip || '-'}</td>
                      <td className="px-4 py-2.5 text-xs">
                        {(event.confidence * 100).toFixed(1)}%
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Threat Intel */}
      {activeTab === 'intel' && (
        <div className="card p-0">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-gray-50 border-b border-gray-200">
                  <th className="text-left px-4 py-3 font-medium text-gray-600">Type</th>
                  <th className="text-left px-4 py-3 font-medium text-gray-600">Indicator</th>
                  <th className="text-left px-4 py-3 font-medium text-gray-600">Threat</th>
                  <th className="text-left px-4 py-3 font-medium text-gray-600">Severity</th>
                  <th className="text-left px-4 py-3 font-medium text-gray-600">Source</th>
                </tr>
              </thead>
              <tbody>
                {intel.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-center py-12 text-gray-400">
                      No threat intelligence indicators
                    </td>
                  </tr>
                ) : (
                  intel.map((item) => (
                    <tr key={item.id} className="border-b border-gray-100 hover:bg-gray-50">
                      <td className="px-4 py-2.5">{item.indicator_type}</td>
                      <td className="px-4 py-2.5 font-mono text-xs">{item.indicator_value}</td>
                      <td className="px-4 py-2.5">{item.threat_type || '-'}</td>
                      <td className="px-4 py-2.5">
                        {item.severity ? (
                          <Badge color={item.severity}>{item.severity}</Badge>
                        ) : '-'}
                      </td>
                      <td className="px-4 py-2.5 text-xs text-gray-500">{item.source || '-'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Top Sources */}
      {activeTab === 'sources' && stats && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="card">
            <h3 className="text-sm font-semibold text-gray-900 mb-4">Top Attack Sources</h3>
            <div className="space-y-2">
              {(stats.top_sources || []).map((src, idx) => (
                <div key={src.ip} className="flex items-center justify-between p-2 bg-gray-50 rounded-lg">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-gray-400">#{idx + 1}</span>
                    <span className="font-mono text-sm">{src.ip}</span>
                  </div>
                  <span className="text-sm font-medium">{src.count} events</span>
                </div>
              ))}
            </div>
          </div>
          <div className="card">
            <h3 className="text-sm font-semibold text-gray-900 mb-4">Top Targets</h3>
            <div className="space-y-2">
              {(stats.top_targets || []).map((tgt, idx) => (
                <div key={tgt.ip} className="flex items-center justify-between p-2 bg-gray-50 rounded-lg">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-gray-400">#{idx + 1}</span>
                    <span className="font-mono text-sm">{tgt.ip}</span>
                  </div>
                  <span className="text-sm font-medium">{tgt.count} events</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Threat type breakdown */}
      {stats?.by_type && Object.keys(stats.by_type).length > 0 && (
        <div className="card">
          <h3 className="text-sm font-semibold text-gray-900 mb-4">Threat Type Breakdown</h3>
          <div className="space-y-3">
            {Object.entries(stats.by_type)
              .sort(([, a], [, b]) => b - a)
              .map(([type, count]) => {
                const pct = stats.total_threats > 0 ? (count / stats.total_threats) * 100 : 0;
                return (
                  <div key={type}>
                    <div className="flex justify-between text-sm mb-1">
                      <span className="font-medium text-gray-900">{type}</span>
                      <span className="text-gray-500">{count} ({pct.toFixed(1)}%)</span>
                    </div>
                    <div className="h-2 bg-gray-100 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-red-500 rounded-full"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
          </div>
        </div>
      )}
    </div>
  );
}
