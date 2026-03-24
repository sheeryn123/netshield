import React from 'react';
import Badge from '../Common/Badge';
import Loading from '../Common/Loading';

export default function FlowViewer({ flows = [], loading = false }) {
  if (loading) return <Loading text="Loading flows..." />;

  return (
    <div className="card p-0">
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-gray-50 border-b border-gray-200">
              <th className="text-left px-4 py-3 font-medium text-gray-600">Flow ID</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Source</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Destination</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Protocol</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Packets</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Bytes</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Duration</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Classification</th>
            </tr>
          </thead>
          <tbody>
            {flows.length === 0 ? (
              <tr>
                <td colSpan={8} className="text-center py-12 text-gray-400">
                  No flow data available
                </td>
              </tr>
            ) : (
              flows.map((flow) => (
                <tr key={flow.flow_id} className="border-b border-gray-100 hover:bg-gray-50">
                  <td className="px-4 py-2.5 font-mono text-xs text-gray-500">
                    {flow.flow_id.substring(0, 12)}...
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs">
                    {flow.src_ip}:{flow.src_port || '-'}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs">
                    {flow.dst_ip}:{flow.dst_port || '-'}
                  </td>
                  <td className="px-4 py-2.5 text-xs">{flow.protocol}</td>
                  <td className="px-4 py-2.5 text-xs">
                    {flow.total_packets} ({flow.fwd_packets}/{flow.bwd_packets})
                  </td>
                  <td className="px-4 py-2.5 text-xs">
                    {formatBytes(flow.total_bytes)}
                  </td>
                  <td className="px-4 py-2.5 text-xs">
                    {flow.duration != null ? `${flow.duration.toFixed(2)}s` : '-'}
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge color={flow.prediction || 'normal'}>
                      {flow.prediction || 'normal'}
                    </Badge>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`;
}
