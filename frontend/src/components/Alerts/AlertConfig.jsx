import React, { useState, useEffect } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import Button from '../Common/Button';
import Badge from '../Common/Badge';
import Modal from '../Common/Modal';
import { useAlertStore } from '../../stores/alertStore';

export default function AlertConfig() {
  const rules = useAlertStore((s) => s.rules);
  const fetchRules = useAlertStore((s) => s.fetchRules);
  const createRule = useAlertStore((s) => s.createRule);
  const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState({
    name: '',
    description: '',
    severity: 'medium',
    cooldown_seconds: 300,
    conditions: '{}',
  });

  useEffect(() => {
    fetchRules();
  }, [fetchRules]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    let conditions;
    try {
      conditions = JSON.parse(form.conditions);
    } catch {
      return;
    }

    const success = await createRule({
      ...form,
      conditions,
      cooldown_seconds: parseInt(form.cooldown_seconds, 10),
    });
    if (success) {
      setShowCreate(false);
      setForm({ name: '', description: '', severity: 'medium', cooldown_seconds: 300, conditions: '{}' });
    }
  };

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-semibold text-gray-900">Alert Rules</h3>
        <Button size="sm" onClick={() => setShowCreate(true)}>
          <Plus className="w-4 h-4 mr-1" /> New Rule
        </Button>
      </div>

      <div className="space-y-2">
        {rules.length === 0 ? (
          <p className="text-sm text-gray-400 text-center py-4">No rules configured</p>
        ) : (
          rules.map((rule) => (
            <div key={rule.id} className="flex items-center justify-between p-3 bg-gray-50 rounded-lg">
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium text-gray-900">{rule.name}</span>
                  <Badge color={rule.severity}>{rule.severity}</Badge>
                  {!rule.is_active && <Badge color="info">Disabled</Badge>}
                </div>
                {rule.description && (
                  <p className="text-xs text-gray-500 mt-0.5">{rule.description}</p>
                )}
              </div>
              <span className="text-xs text-gray-400">
                Cooldown: {rule.cooldown_seconds}s
              </span>
            </div>
          ))
        )}
      </div>

      <Modal isOpen={showCreate} onClose={() => setShowCreate(false)} title="Create Alert Rule">
        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">Rule Name</label>
            <input
              type="text"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              className="input-field"
              required
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">Description</label>
            <textarea
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
              className="input-field h-16 resize-none"
            />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-sm font-medium text-gray-700 mb-1">Severity</label>
              <select
                value={form.severity}
                onChange={(e) => setForm({ ...form, severity: e.target.value })}
                className="input-field"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>
            <div>
              <label className="block text-sm font-medium text-gray-700 mb-1">Cooldown (sec)</label>
              <input
                type="number"
                value={form.cooldown_seconds}
                onChange={(e) => setForm({ ...form, cooldown_seconds: e.target.value })}
                className="input-field"
                min="0"
              />
            </div>
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">
              Conditions (JSON)
            </label>
            <textarea
              value={form.conditions}
              onChange={(e) => setForm({ ...form, conditions: e.target.value })}
              className="input-field h-24 font-mono text-xs resize-none"
              placeholder='{"dst_port": {"op": "eq", "value": 22}}'
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" type="button" onClick={() => setShowCreate(false)}>
              Cancel
            </Button>
            <Button type="submit">Create Rule</Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
