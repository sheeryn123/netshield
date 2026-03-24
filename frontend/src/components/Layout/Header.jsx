import React, { useState, useEffect } from 'react';
import { Bell, Search, Activity } from 'lucide-react';
import { useAlertStore } from '../../stores/alertStore';

export default function Header() {
  const [searchQuery, setSearchQuery] = useState('');
  const alerts = useAlertStore((s) => s.alerts);
  const openAlerts = alerts.filter((a) => a.status === 'open');
  const criticalCount = openAlerts.filter((a) => a.severity === 'critical').length;

  return (
    <header className="h-16 bg-white border-b border-gray-200 flex items-center justify-between px-6 sticky top-0 z-20">
      {/* Search */}
      <div className="relative w-96">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400" />
        <input
          type="text"
          placeholder="Search IPs, alerts, flows..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          className="input-field pl-10"
        />
      </div>

      {/* Right section */}
      <div className="flex items-center gap-4">
        {/* System status */}
        <div className="flex items-center gap-2 text-sm text-gray-500">
          <Activity className="w-4 h-4 text-green-500" />
          <span>System Active</span>
        </div>

        {/* Notifications */}
        <button className="relative p-2 text-gray-500 hover:text-gray-700 hover:bg-gray-100 rounded-lg transition-colors">
          <Bell className="w-5 h-5" />
          {criticalCount > 0 && (
            <span className="absolute -top-0.5 -right-0.5 w-5 h-5 bg-red-500 text-white text-xs rounded-full flex items-center justify-center font-medium">
              {criticalCount > 9 ? '9+' : criticalCount}
            </span>
          )}
        </button>
      </div>
    </header>
  );
}
