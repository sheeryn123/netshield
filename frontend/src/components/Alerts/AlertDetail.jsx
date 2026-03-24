import React, { useState } from 'react';
import { formatDistanceToNow, format } from 'date-fns';
import Badge from '../Common/Badge';
import Button from '../Common/Button';
import Modal from '../Common/Modal';
import { useAlertStore } from '../../stores/alertStore';

export default function AlertDetail({ alert, isOpen, onClose }) {
  const updateAlert = useAlertStore((s) => s.updateAlert);
  const [notes, setNotes] = useState('');

  if (!alert) return null;

  const handleStatusChange = async (newStatus) => {
    await updateAlert(alert.alert_id, {
      status: newStatus,
      resolution_notes: notes || undefined,
    });
    if (newStatus === 'resolved') onClose();
  };

  return (
    <Modal isOpen={isOpen} onClose={onClose} title="Alert Details" size="lg">
      <div className="space-y-5">
        {/* Header */}
        <div className="flex items-center gap-2">
          <Badge color={alert.severity}>{alert.severity}</Badge>
          <Badge color={alert.status}>{alert.status}</Badge>
          {alert.threat_type && <Badge color={alert.threat_type}>{alert.threat_type}</Badge>}
        </div>

        <h3 className="text-lg font-semibold text-gray-900">{alert.title}</h3>

        {alert.description && (
          <p className="text-sm text-gray-600">{alert.description}</p>
        )}

        {/* Details grid */}
        <div className="grid grid-cols-2 gap-4">
          <Detail label="Alert ID" value={alert.alert_id} mono />
          <Detail label="Category" value={alert.category} />
          <Detail
            label="Source"
            value={`${alert.src_ip || '-'}:${alert.src_port || '-'}`}
            mono
          />
          <Detail
            label="Destination"
            value={`${alert.dst_ip || '-'}:${alert.dst_port || '-'}`}
            mono
          />
          <Detail label="Protocol" value={alert.protocol || '-'} />
          <Detail
            label="Confidence"
            value={alert.confidence != null ? `${(alert.confidence * 100).toFixed(1)}%` : '-'}
          />
          <Detail label="Occurrences" value={alert.occurrence_count} />
          <Detail
            label="First Seen"
            value={alert.first_seen ? format(new Date(alert.first_seen), 'PPpp') : '-'}
          />
          <Detail
            label="Last Seen"
            value={alert.last_seen ? format(new Date(alert.last_seen), 'PPpp') : '-'}
          />
          <Detail
            label="Created"
            value={
              alert.timestamp
                ? formatDistanceToNow(new Date(alert.timestamp), { addSuffix: true })
                : '-'
            }
          />
        </div>

        {/* Raw evidence */}
        {alert.raw_evidence && (
          <div>
            <p className="text-sm font-medium text-gray-700 mb-2">Raw Evidence</p>
            <pre className="bg-gray-50 rounded-lg p-3 text-xs font-mono overflow-auto max-h-40">
              {JSON.stringify(alert.raw_evidence, null, 2)}
            </pre>
          </div>
        )}

        {/* Resolution notes */}
        {alert.status !== 'resolved' && (
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">
              Resolution Notes
            </label>
            <textarea
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              className="input-field h-20 resize-none"
              placeholder="Add notes about this alert..."
            />
          </div>
        )}

        {alert.resolution_notes && (
          <div>
            <p className="text-sm font-medium text-gray-700 mb-1">Resolution Notes</p>
            <p className="text-sm text-gray-600 bg-gray-50 rounded-lg p-3">
              {alert.resolution_notes}
            </p>
          </div>
        )}

        {/* Actions */}
        {alert.status !== 'resolved' && (
          <div className="flex gap-2 pt-2 border-t border-gray-200">
            {alert.status === 'open' && (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => handleStatusChange('investigating')}
              >
                Investigate
              </Button>
            )}
            <Button
              variant="primary"
              size="sm"
              onClick={() => handleStatusChange('resolved')}
            >
              Resolve
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => handleStatusChange('false_positive')}
            >
              False Positive
            </Button>
            <Button
              variant="danger"
              size="sm"
              onClick={() => handleStatusChange('escalated')}
            >
              Escalate
            </Button>
          </div>
        )}
      </div>
    </Modal>
  );
}

function Detail({ label, value, mono = false }) {
  return (
    <div>
      <p className="text-xs text-gray-500">{label}</p>
      <p className={`text-sm text-gray-900 ${mono ? 'font-mono' : ''}`}>{value}</p>
    </div>
  );
}
