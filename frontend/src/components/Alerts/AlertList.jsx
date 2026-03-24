import React from 'react';
import { formatDistanceToNow } from 'date-fns';
import Badge from '../Common/Badge';
import Loading from '../Common/Loading';

export default function AlertList({ alerts = [], loading = false, onSelect }) {
  if (loading) return <Loading text="Loading alerts..." />;

  return (
    <div className="space-y-2">
      {alerts.length === 0 ? (
        <div className="card text-center py-12">
          <p className="text-gray-400">No alerts found</p>
        </div>
      ) : (
        alerts.map((alert) => (
          <div
            key={alert.alert_id}
            onClick={() => onSelect?.(alert)}
            className="card p-4 cursor-pointer hover:shadow-md transition-shadow"
          >
            <div className="flex items-start justify-between">
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-1">
                  <Badge color={alert.severity}>{alert.severity}</Badge>
                  <Badge color={alert.status}>{alert.status}</Badge>
                  {alert.occurrence_count > 1 && (
                    <span className="text-xs text-gray-500 bg-gray-100 px-1.5 py-0.5 rounded">
                      x{alert.occurrence_count}
                    </span>
                  )}
                </div>
                <h4 className="text-sm font-medium text-gray-900 truncate">{alert.title}</h4>
                {alert.description && (
                  <p className="text-xs text-gray-500 mt-0.5 line-clamp-2">
                    {alert.description}
                  </p>
                )}
                <div className="flex items-center gap-4 mt-2 text-xs text-gray-400">
                  <span className="font-mono">
                    {alert.src_ip}
                    {alert.src_port ? `:${alert.src_port}` : ''}
                    {' -> '}
                    {alert.dst_ip}
                    {alert.dst_port ? `:${alert.dst_port}` : ''}
                  </span>
                  {alert.threat_type && (
                    <Badge color={alert.threat_type}>{alert.threat_type}</Badge>
                  )}
                </div>
              </div>
              <div className="text-right ml-4 flex-shrink-0">
                <p className="text-xs text-gray-400">
                  {alert.timestamp
                    ? formatDistanceToNow(new Date(alert.timestamp), { addSuffix: true })
                    : '-'}
                </p>
                {alert.confidence != null && (
                  <p className="text-xs text-gray-500 mt-1">
                    {(alert.confidence * 100).toFixed(1)}%
                  </p>
                )}
              </div>
            </div>
          </div>
        ))
      )}
    </div>
  );
}
