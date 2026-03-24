import React, { useState, useRef } from 'react';
import { Upload, FileUp, CheckCircle, XCircle } from 'lucide-react';
import { dashboardApi } from '../../api/dashboard';
import Button from '../Common/Button';
import Badge from '../Common/Badge';
import toast from 'react-hot-toast';

export default function PcapUpload() {
  const [file, setFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [result, setResult] = useState(null);
  const fileInputRef = useRef(null);

  const handleFileSelect = (e) => {
    const selected = e.target.files[0];
    if (selected) {
      setFile(selected);
      setResult(null);
    }
  };

  const handleUpload = async () => {
    if (!file) return;
    setUploading(true);

    try {
      const { data } = await dashboardApi.uploadPcap(file);
      setResult(data);
      toast.success(`Analyzed ${data.total_packets} packets`);
    } catch (error) {
      const msg = error.response?.data?.detail || 'Upload failed';
      toast.error(msg);
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="card">
      <h3 className="text-sm font-semibold text-gray-900 mb-4">PCAP File Analysis</h3>

      {/* Drop zone */}
      <div
        className="border-2 border-dashed border-gray-300 rounded-lg p-8 text-center hover:border-brand-400 transition-colors cursor-pointer"
        onClick={() => fileInputRef.current?.click()}
      >
        <input
          ref={fileInputRef}
          type="file"
          accept=".pcap,.pcapng,.cap"
          onChange={handleFileSelect}
          className="hidden"
        />
        <Upload className="w-10 h-10 text-gray-400 mx-auto mb-3" />
        <p className="text-sm text-gray-600">
          {file ? file.name : 'Click to select a PCAP file'}
        </p>
        {file && (
          <p className="text-xs text-gray-400 mt-1">
            {(file.size / (1024 * 1024)).toFixed(2)} MB
          </p>
        )}
      </div>

      {file && (
        <div className="mt-4">
          <Button onClick={handleUpload} loading={uploading} className="w-full">
            <FileUp className="w-4 h-4 mr-2" />
            Analyze PCAP
          </Button>
        </div>
      )}

      {/* Results */}
      {result && (
        <div className="mt-6 space-y-4">
          <div className="flex items-center gap-2">
            <CheckCircle className="w-5 h-5 text-green-500" />
            <span className="text-sm font-medium text-gray-900">Analysis Complete</span>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="bg-gray-50 rounded-lg p-3">
              <p className="text-xs text-gray-500">Total Packets</p>
              <p className="text-lg font-bold">{result.total_packets.toLocaleString()}</p>
            </div>
            <div className="bg-gray-50 rounded-lg p-3">
              <p className="text-xs text-gray-500">Duration</p>
              <p className="text-lg font-bold">{result.duration.toFixed(2)}s</p>
            </div>
            <div className="bg-red-50 rounded-lg p-3">
              <p className="text-xs text-gray-500">Threats</p>
              <p className="text-lg font-bold text-red-600">{result.threats_detected}</p>
            </div>
            <div className="bg-amber-50 rounded-lg p-3">
              <p className="text-xs text-gray-500">Anomalies</p>
              <p className="text-lg font-bold text-amber-600">{result.anomalies_detected}</p>
            </div>
          </div>

          {result.protocols?.length > 0 && (
            <div>
              <p className="text-xs text-gray-500 mb-2">Protocols</p>
              <div className="flex flex-wrap gap-1.5">
                {result.protocols.map((p) => (
                  <Badge key={p.protocol} color="info">
                    {p.protocol}: {p.count} ({p.percentage}%)
                  </Badge>
                ))}
              </div>
            </div>
          )}

          {result.predictions && Object.keys(result.predictions).length > 0 && (
            <div>
              <p className="text-xs text-gray-500 mb-2">Classifications</p>
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(result.predictions).map(([pred, count]) => (
                  <Badge key={pred} color={pred}>
                    {pred}: {count}
                  </Badge>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
