import React, { useEffect, useState } from 'react';
import { Network } from 'lucide-react';
import PacketTable from '../components/Traffic/PacketTable';
import FlowViewer from '../components/Traffic/FlowViewer';
import PcapUpload from '../components/Traffic/PcapUpload';
import ProtocolDistribution from '../components/Traffic/ProtocolDistribution';
import { useTrafficStore } from '../stores/trafficStore';

const tabs = [
  { id: 'packets', label: 'Packets' },
  { id: 'flows', label: 'Flows' },
  { id: 'pcap', label: 'PCAP Upload' },
];

export default function TrafficPage() {
  const [activeTab, setActiveTab] = useState('packets');
  const [filters, setFilters] = useState({});
  const {
    packets, flows, protocols, loading, totalPackets,
    currentPage, pageSize,
    fetchPackets, fetchFlows, fetchProtocols, setPage,
  } = useTrafficStore();

  useEffect(() => {
    if (activeTab === 'packets') fetchPackets(filters);
    if (activeTab === 'flows') fetchFlows(filters);
    fetchProtocols(24);
  }, [activeTab, currentPage, fetchPackets, fetchFlows, fetchProtocols, filters]);

  const handlePageChange = (page) => {
    setPage(page);
  };

  const handleFilter = (field, value) => {
    setFilters((prev) => {
      const next = { ...prev };
      if (value) next[field] = value;
      else delete next[field];
      return next;
    });
    setPage(1);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Traffic Analysis</h1>
        <p className="text-sm text-gray-500 mt-0.5">
          Inspect network packets, flows, and upload PCAP files
        </p>
      </div>

      {/* Tabs */}
      <div className="flex gap-1 bg-gray-100 p-1 rounded-lg w-fit">
        {tabs.map((tab) => (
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
      {(activeTab === 'packets' || activeTab === 'flows') && (
        <div className="flex gap-3 flex-wrap">
          <input
            type="text"
            placeholder="Source IP"
            className="input-field w-40"
            onChange={(e) => handleFilter('src_ip', e.target.value)}
          />
          <input
            type="text"
            placeholder="Destination IP"
            className="input-field w-40"
            onChange={(e) => handleFilter('dst_ip', e.target.value)}
          />
          <select
            className="input-field w-36"
            onChange={(e) => handleFilter('protocol', e.target.value)}
            defaultValue=""
          >
            <option value="">All Protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
          </select>
          <select
            className="input-field w-36"
            onChange={(e) => handleFilter('prediction', e.target.value)}
            defaultValue=""
          >
            <option value="">All Classes</option>
            <option value="normal">Normal</option>
            <option value="dos">DoS</option>
            <option value="probe">Probe</option>
            <option value="r2l">R2L</option>
            <option value="u2r">U2R</option>
          </select>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        <div className="lg:col-span-3">
          {activeTab === 'packets' && (
            <PacketTable
              packets={packets}
              loading={loading}
              total={totalPackets}
              page={currentPage}
              pageSize={pageSize}
              onPageChange={handlePageChange}
            />
          )}
          {activeTab === 'flows' && (
            <FlowViewer flows={flows} loading={loading} />
          )}
          {activeTab === 'pcap' && <PcapUpload />}
        </div>
        <div>
          <ProtocolDistribution protocols={protocols} />
        </div>
      </div>
    </div>
  );
}
