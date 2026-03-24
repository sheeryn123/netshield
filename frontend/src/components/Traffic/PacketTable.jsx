import React from 'react';
import { formatDistanceToNow } from 'date-fns';
import Badge from '../Common/Badge';
import Loading from '../Common/Loading';

export default function PacketTable({ packets = [], loading = false, total = 0, page = 1, pageSize = 50, onPageChange }) {
  if (loading) return <Loading text="Loading packets..." />;

  const totalPages = Math.ceil(total / pageSize);

  return (
    <div className="card p-0">
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-gray-50 border-b border-gray-200">
              <th className="text-left px-4 py-3 font-medium text-gray-600">Time</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Source</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Destination</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Protocol</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Size</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Classification</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Confidence</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Anomaly</th>
            </tr>
          </thead>
          <tbody>
            {packets.length === 0 ? (
              <tr>
                <td colSpan={8} className="text-center py-12 text-gray-400">
                  No packet data available
                </td>
              </tr>
            ) : (
              packets.map((pkt) => (
                <tr key={pkt.id} className="border-b border-gray-100 hover:bg-gray-50">
                  <td className="px-4 py-2.5 text-xs text-gray-500 whitespace-nowrap">
                    {pkt.timestamp
                      ? formatDistanceToNow(new Date(pkt.timestamp), { addSuffix: true })
                      : '-'}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs">
                    {pkt.src_ip}
                    {pkt.src_port ? `:${pkt.src_port}` : ''}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs">
                    {pkt.dst_ip}
                    {pkt.dst_port ? `:${pkt.dst_port}` : ''}
                  </td>
                  <td className="px-4 py-2.5">
                    <span className="text-xs font-medium">{pkt.protocol_name || '-'}</span>
                  </td>
                  <td className="px-4 py-2.5 text-xs">{pkt.packet_size}B</td>
                  <td className="px-4 py-2.5">
                    <Badge color={pkt.prediction || 'normal'}>
                      {pkt.prediction || 'normal'}
                    </Badge>
                  </td>
                  <td className="px-4 py-2.5 text-xs">
                    {pkt.confidence != null ? `${(pkt.confidence * 100).toFixed(1)}%` : '-'}
                  </td>
                  <td className="px-4 py-2.5">
                    {pkt.is_anomaly ? (
                      <Badge color="critical">Anomaly</Badge>
                    ) : (
                      <span className="text-xs text-gray-400">Normal</span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {totalPages > 1 && (
        <div className="flex items-center justify-between px-4 py-3 border-t border-gray-200">
          <p className="text-sm text-gray-500">
            Showing {(page - 1) * pageSize + 1} to {Math.min(page * pageSize, total)} of{' '}
            {total.toLocaleString()} packets
          </p>
          <div className="flex gap-1">
            <button
              onClick={() => onPageChange(page - 1)}
              disabled={page <= 1}
              className="btn-secondary text-xs px-3 py-1"
            >
              Previous
            </button>
            <button
              onClick={() => onPageChange(page + 1)}
              disabled={page >= totalPages}
              className="btn-secondary text-xs px-3 py-1"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
