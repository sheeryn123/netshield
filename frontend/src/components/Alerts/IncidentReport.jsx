import React, { useState } from 'react';
import { FileText, Download } from 'lucide-react';
import Button from '../Common/Button';

export default function IncidentReport({ alerts = [] }) {
  const [generating, setGenerating] = useState(false);

  const generateReport = () => {
    setGenerating(true);

    // Build report client-side
    const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    alerts.forEach((a) => {
      const sev = a.severity || 'info';
      severityCounts[sev] = (severityCounts[sev] || 0) + 1;
    });

    const threatCounts = {};
    alerts.forEach((a) => {
      const t = a.threat_type || 'unknown';
      threatCounts[t] = (threatCounts[t] || 0) + 1;
    });

    const srcCounts = {};
    alerts.forEach((a) => {
      if (a.src_ip) srcCounts[a.src_ip] = (srcCounts[a.src_ip] || 0) + 1;
    });

    const topSources = Object.entries(srcCounts)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 10);

    const now = new Date().toISOString().replace(/[:.]/g, '-');

    let report = `NETSHIELD INCIDENT REPORT\n`;
    report += `Generated: ${new Date().toUTCString()}\n`;
    report += `${'='.repeat(60)}\n\n`;
    report += `EXECUTIVE SUMMARY\n`;
    report += `Total Alerts: ${alerts.length}\n`;
    report += `Critical: ${severityCounts.critical} | High: ${severityCounts.high}\n`;
    report += `Medium: ${severityCounts.medium} | Low: ${severityCounts.low}\n\n`;
    report += `THREAT BREAKDOWN\n`;
    Object.entries(threatCounts).forEach(([type, count]) => {
      report += `  ${type}: ${count} (${((count / alerts.length) * 100).toFixed(1)}%)\n`;
    });
    report += `\nTOP ATTACK SOURCES\n`;
    topSources.forEach(([ip, count]) => {
      report += `  ${ip}: ${count} alerts\n`;
    });
    report += `\nALERT DETAILS\n`;
    alerts.slice(0, 20).forEach((a) => {
      report += `  [${a.severity?.toUpperCase()}] ${a.title}\n`;
      report += `    ${a.src_ip || '-'} -> ${a.dst_ip || '-'} | ${a.threat_type || '-'}\n`;
    });

    // Download
    const blob = new Blob([report], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `netshield-report-${now}.txt`;
    link.click();
    URL.revokeObjectURL(url);

    setGenerating(false);
  };

  return (
    <div className="card">
      <div className="flex items-center gap-2 mb-4">
        <FileText className="w-5 h-5 text-brand-600" />
        <h3 className="text-sm font-semibold text-gray-900">Incident Report</h3>
      </div>

      <p className="text-sm text-gray-600 mb-4">
        Generate an incident report from the current alert data. The report includes
        severity breakdown, threat analysis, top attack sources, and recommendations.
      </p>

      <div className="bg-gray-50 rounded-lg p-3 mb-4">
        <div className="grid grid-cols-3 gap-4 text-center">
          <div>
            <p className="text-xl font-bold text-gray-900">{alerts.length}</p>
            <p className="text-xs text-gray-500">Total Alerts</p>
          </div>
          <div>
            <p className="text-xl font-bold text-red-600">
              {alerts.filter((a) => a.severity === 'critical' || a.severity === 'high').length}
            </p>
            <p className="text-xs text-gray-500">Critical/High</p>
          </div>
          <div>
            <p className="text-xl font-bold text-gray-900">
              {new Set(alerts.map((a) => a.src_ip).filter(Boolean)).size}
            </p>
            <p className="text-xs text-gray-500">Unique Sources</p>
          </div>
        </div>
      </div>

      <Button onClick={generateReport} loading={generating} className="w-full">
        <Download className="w-4 h-4 mr-2" />
        Generate Report
      </Button>
    </div>
  );
}
