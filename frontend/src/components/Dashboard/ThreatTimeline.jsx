import React from 'react';
import Badge from '../Common/Badge';
import { formatDistanceToNow } from 'date-fns';

export default function ThreatTimeline({ threats = [] }) {
  if (!threats.length) {
    return (
      <div className="card">
        <h3 className="text-sm font-semibold text-gray-900 mb-4">Threat Timeline</h3>
        <p className="text-sm text-gray-500 text-center py-8">No threats detected</p>
      </div>
    );
  }

  return (
    <div className="card">
      <h3 className="text-sm font-semibold text-gray-900 mb-4">Threat Timeline</h3>
      <div className="space-y-3 max-h-80 overflow-y-auto">
        {threats.map((threat, idx) => (
          <div key={idx} className="flex items-start gap-3 p-2 rounded-lg hover:bg-gray-50">
            <div className="mt-1.5 w-2 h-2 rounded-full bg-red-500 flex-shrink-0" />
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2">
                <Badge color={threat.threat_type}>{threat.threat_type}</Badge>
                <span className="text-xs text-gray-500">
                  {threat.count} {threat.count === 1 ? 'event' : 'events'}
                </span>
              </div>
              <p className="text-xs text-gray-500 mt-0.5">
                {threat.percentage}% of all threats
              </p>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
