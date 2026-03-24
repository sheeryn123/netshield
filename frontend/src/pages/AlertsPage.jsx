import React, { useEffect, useState } from 'react';
import AlertList from '../components/Alerts/AlertList';
import AlertDetail from '../components/Alerts/AlertDetail';
import AlertConfig from '../components/Alerts/AlertConfig';
import IncidentReport from '../components/Alerts/IncidentReport';
import Badge from '../components/Common/Badge';
import { useAlertStore } from '../stores/alertStore';

export default function AlertsPage() {
  const { alerts, summary, loading, fetchAlerts, fetchSummary } = useAlertStore();
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [filters, setFilters] = useState({});
  const [activeTab, setActiveTab] = useState('alerts');

  useEffect(() => {
    fetchAlerts(filters);
    fetchSummary(24);
  }, [fetchAlerts, fetchSummary, filters]);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Alert Management</h1>
          <p className="text-sm text-gray-500 mt-0.5">
            Monitor, investigate, and resolve security alerts
          </p>
        </div>
      </div>

      {/* Summary cards */}
      {summary && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <SummaryCard
            label="Total"
            value={summary.total}
            onClick={() => setFilters({})}
          />
          <SummaryCard
            label="Critical"
            value={summary.by_severity?.critical || 0}
            color="text-red-600"
            onClick={() => setFilters({ severity: 'critical' })}
          />
          <SummaryCard
            label="High"
            value={summary.by_severity?.high || 0}
            color="text-orange-600"
            onClick={() => setFilters({ severity: 'high' })}
          />
          <SummaryCard
            label="Open"
            value={summary.open}
            color="text-amber-600"
            onClick={() => setFilters({ status: 'open' })}
          />
          <SummaryCard
            label="Resolved"
            value={summary.resolved}
            color="text-green-600"
            onClick={() => setFilters({ status: 'resolved' })}
          />
        </div>
      )}

      {/* Tabs */}
      <div className="flex gap-1 bg-gray-100 p-1 rounded-lg w-fit">
        {[
          { id: 'alerts', label: 'Alerts' },
          { id: 'rules', label: 'Rules' },
          { id: 'report', label: 'Report' },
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

      {/* Filters */}
      {activeTab === 'alerts' && (
        <div className="flex gap-3 flex-wrap">
          <select
            className="input-field w-36"
            onChange={(e) =>
              setFilters((prev) => {
                const next = { ...prev };
                if (e.target.value) next.severity = e.target.value;
                else delete next.severity;
                return next;
              })
            }
            value={filters.severity || ''}
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          <select
            className="input-field w-36"
            onChange={(e) =>
              setFilters((prev) => {
                const next = { ...prev };
                if (e.target.value) next.status = e.target.value;
                else delete next.status;
                return next;
              })
            }
            value={filters.status || ''}
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
            <option value="escalated">Escalated</option>
          </select>
          <input
            type="text"
            placeholder="Source IP"
            className="input-field w-40"
            onChange={(e) =>
              setFilters((prev) => {
                const next = { ...prev };
                if (e.target.value) next.src_ip = e.target.value;
                else delete next.src_ip;
                return next;
              })
            }
          />
        </div>
      )}

      {/* Content */}
      {activeTab === 'alerts' && (
        <AlertList alerts={alerts} loading={loading} onSelect={setSelectedAlert} />
      )}
      {activeTab === 'rules' && <AlertConfig />}
      {activeTab === 'report' && <IncidentReport alerts={alerts} />}

      {/* Detail modal */}
      <AlertDetail
        alert={selectedAlert}
        isOpen={!!selectedAlert}
        onClose={() => setSelectedAlert(null)}
      />
    </div>
  );
}

function SummaryCard({ label, value, color = 'text-gray-900', onClick }) {
  return (
    <button
      onClick={onClick}
      className="card p-3 text-center hover:shadow-md transition-shadow"
    >
      <p className={`text-2xl font-bold ${color}`}>{value}</p>
      <p className="text-xs text-gray-500">{label}</p>
    </button>
  );
}
