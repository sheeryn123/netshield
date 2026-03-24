import React from 'react';
import { Network, ShieldAlert, Bug, Activity } from 'lucide-react';

const cards = [
  {
    key: 'packets',
    label: 'Total Packets',
    icon: Network,
    color: 'text-blue-600',
    bg: 'bg-blue-50',
    getValue: (s) => s?.traffic?.total_packets?.toLocaleString() || '0',
  },
  {
    key: 'alerts',
    label: 'Open Alerts',
    icon: ShieldAlert,
    color: 'text-amber-600',
    bg: 'bg-amber-50',
    getValue: (s) => s?.alert_summary?.by_status?.open?.toString() || '0',
  },
  {
    key: 'threats',
    label: 'Threats Detected',
    icon: Bug,
    color: 'text-red-600',
    bg: 'bg-red-50',
    getValue: (s) => s?.threat_summary?.total?.toString() || '0',
  },
  {
    key: 'flows',
    label: 'Active Flows',
    icon: Activity,
    color: 'text-green-600',
    bg: 'bg-green-50',
    getValue: (s) => s?.traffic?.active_flows?.toString() || '0',
  },
];

export default function StatsCards({ stats }) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      {cards.map(({ key, label, icon: Icon, color, bg, getValue }) => (
        <div key={key} className="card flex items-center gap-4">
          <div className={`p-3 rounded-lg ${bg}`}>
            <Icon className={`w-6 h-6 ${color}`} />
          </div>
          <div>
            <p className="text-sm text-gray-500">{label}</p>
            <p className="text-2xl font-bold text-gray-900">{getValue(stats)}</p>
          </div>
        </div>
      ))}
    </div>
  );
}
