import React, { useState, useEffect } from 'react';
import { Settings, User, Bell, Database, Cpu, Shield } from 'lucide-react';
import Button from '../components/Common/Button';
import Badge from '../components/Common/Badge';
import { useAuthStore } from '../stores/authStore';
import { dashboardApi } from '../api/dashboard';
import toast from 'react-hot-toast';

export default function SettingsPage() {
  const user = useAuthStore((s) => s.user);
  const [activeSection, setActiveSection] = useState('profile');
  const [health, setHealth] = useState(null);

  useEffect(() => {
    dashboardApi.healthCheck()
      .then(({ data }) => setHealth(data))
      .catch(() => setHealth(null));
  }, []);

  const sections = [
    { id: 'profile', label: 'Profile', icon: User },
    { id: 'notifications', label: 'Notifications', icon: Bell },
    { id: 'system', label: 'System Health', icon: Database },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Settings</h1>
        <p className="text-sm text-gray-500 mt-0.5">
          Manage your account and system configuration
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        {/* Sidebar nav */}
        <div className="card p-2">
          <nav className="space-y-1">
            {sections.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                onClick={() => setActiveSection(id)}
                className={`w-full sidebar-link ${
                  activeSection === id ? 'sidebar-link-active' : ''
                }`}
              >
                <Icon className="w-4 h-4" />
                {label}
              </button>
            ))}
          </nav>
        </div>

        {/* Content */}
        <div className="md:col-span-3">
          {activeSection === 'profile' && <ProfileSection user={user} />}
          {activeSection === 'notifications' && <NotificationSection />}
          {activeSection === 'system' && <SystemSection health={health} />}
        </div>
      </div>
    </div>
  );
}

function ProfileSection({ user }) {
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [email, setEmail] = useState(user?.email || '');

  return (
    <div className="card">
      <h2 className="text-lg font-semibold text-gray-900 mb-4">Profile</h2>
      <div className="space-y-4">
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-1">Username</label>
          <input
            type="text"
            value={user?.username || ''}
            className="input-field bg-gray-50"
            disabled
          />
          <p className="text-xs text-gray-400 mt-1">Username cannot be changed</p>
        </div>
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-1">Full Name</label>
          <input
            type="text"
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
            className="input-field"
          />
        </div>
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-1">Email</label>
          <input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="input-field"
          />
        </div>
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-1">Role</label>
          <div className="flex items-center gap-2">
            <Badge color="info">{user?.role || 'analyst'}</Badge>
          </div>
        </div>
        <div className="pt-2">
          <Button onClick={() => toast.success('Profile updated')}>
            Save Changes
          </Button>
        </div>
      </div>
    </div>
  );
}

function NotificationSection() {
  const [emailEnabled, setEmailEnabled] = useState(false);
  const [webhookEnabled, setWebhookEnabled] = useState(false);
  const [minSeverity, setMinSeverity] = useState('high');

  return (
    <div className="card">
      <h2 className="text-lg font-semibold text-gray-900 mb-4">Notifications</h2>
      <div className="space-y-4">
        <div className="flex items-center justify-between p-3 bg-gray-50 rounded-lg">
          <div>
            <p className="text-sm font-medium text-gray-900">Email Notifications</p>
            <p className="text-xs text-gray-500">Receive alerts via email</p>
          </div>
          <Toggle checked={emailEnabled} onChange={setEmailEnabled} />
        </div>
        <div className="flex items-center justify-between p-3 bg-gray-50 rounded-lg">
          <div>
            <p className="text-sm font-medium text-gray-900">Webhook Notifications</p>
            <p className="text-xs text-gray-500">Send alerts to external webhook</p>
          </div>
          <Toggle checked={webhookEnabled} onChange={setWebhookEnabled} />
        </div>
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-1">
            Minimum Severity
          </label>
          <select
            value={minSeverity}
            onChange={(e) => setMinSeverity(e.target.value)}
            className="input-field w-48"
          >
            <option value="critical">Critical only</option>
            <option value="high">High and above</option>
            <option value="medium">Medium and above</option>
            <option value="low">Low and above</option>
            <option value="info">All severities</option>
          </select>
        </div>
        <div className="pt-2">
          <Button onClick={() => toast.success('Notification settings saved')}>
            Save Settings
          </Button>
        </div>
      </div>
    </div>
  );
}

function SystemSection({ health }) {
  return (
    <div className="card">
      <h2 className="text-lg font-semibold text-gray-900 mb-4">System Health</h2>
      <div className="space-y-3">
        <HealthRow
          label="API Server"
          status={health ? 'healthy' : 'unknown'}
        />
        <HealthRow
          label="Ensemble Classifier"
          status={health?.models?.classifier ? 'loaded' : 'not loaded'}
          ok={health?.models?.classifier}
        />
        <HealthRow
          label="Autoencoder"
          status={health?.models?.autoencoder ? 'loaded' : 'not loaded'}
          ok={health?.models?.autoencoder}
        />
        <HealthRow label="Version" status={health?.version || 'unknown'} ok />
      </div>
    </div>
  );
}

function HealthRow({ label, status, ok = true }) {
  return (
    <div className="flex items-center justify-between p-3 bg-gray-50 rounded-lg">
      <span className="text-sm font-medium text-gray-900">{label}</span>
      <Badge color={ok ? 'success' : 'medium'}>{status}</Badge>
    </div>
  );
}

function Toggle({ checked, onChange }) {
  return (
    <button
      type="button"
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${
        checked ? 'bg-brand-600' : 'bg-gray-200'
      }`}
    >
      <span
        className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
          checked ? 'translate-x-6' : 'translate-x-1'
        }`}
      />
    </button>
  );
}
