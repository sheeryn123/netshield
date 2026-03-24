import React from 'react';
import { useTrafficStore } from '../../stores/trafficStore';
import Badge from '../Common/Badge';

export default function LiveTraffic() {
  const livePackets = useTrafficStore((s) => s.livePackets);

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-semibold text-gray-900">Live Traffic Feed</h3>
        <div className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-full bg-green-500 animate-pulse" />
          <span className="text-xs text-gray-500">Live</span>
        </div>
      </div>

      <div className="overflow-auto max-h-72">
        <table className="w-full text-xs">
          <thead>
            <tr className="text-gray-500 border-b border-gray-100">
              <th className="text-left py-1.5 font-medium">Source</th>
              <th className="text-left py-1.5 font-medium">Destination</th>
              <th className="text-left py-1.5 font-medium">Protocol</th>
              <th className="text-left py-1.5 font-medium">Size</th>
              <th className="text-left py-1.5 font-medium">Class</th>
            </tr>
          </thead>
          <tbody>
            {livePackets.length === 0 ? (
              <tr>
                <td colSpan={5} className="text-center py-8 text-gray-400">
                  Waiting for traffic data...
                </td>
              </tr>
            ) : (
              livePackets.slice(0, 30).map((pkt, idx) => (
                <tr key={idx} className="border-b border-gray-50 hover:bg-gray-50">
                  <td className="py-1.5 font-mono">{pkt.src_ip}</td>
                  <td className="py-1.5 font-mono">{pkt.dst_ip}</td>
                  <td className="py-1.5">{pkt.protocol || pkt.protocol_name}</td>
                  <td className="py-1.5">{pkt.packet_size}B</td>
                  <td className="py-1.5">
                    {pkt.prediction && pkt.prediction !== 'normal' ? (
                      <Badge color={pkt.prediction}>{pkt.prediction}</Badge>
                    ) : (
                      <span className="text-gray-400">normal</span>
                    )}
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
