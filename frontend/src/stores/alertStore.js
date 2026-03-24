import { create } from 'zustand';
import { alertsApi } from '../api/alerts';
import toast from 'react-hot-toast';

export const useAlertStore = create((set, get) => ({
  alerts: [],
  selectedAlert: null,
  summary: null,
  rules: [],
  loading: false,

  fetchAlerts: async (params = {}) => {
    set({ loading: true });
    try {
      const { data } = await alertsApi.getAlerts(params);
      set({ alerts: data, loading: false });
    } catch (error) {
      set({ loading: false });
      console.error('Failed to fetch alerts:', error);
    }
  },

  fetchAlert: async (alertId) => {
    try {
      const { data } = await alertsApi.getAlert(alertId);
      set({ selectedAlert: data });
    } catch (error) {
      console.error('Failed to fetch alert:', error);
    }
  },

  fetchSummary: async (hours = 24) => {
    try {
      const { data } = await alertsApi.getSummary(hours);
      set({ summary: data });
    } catch (error) {
      console.error('Failed to fetch summary:', error);
    }
  },

  updateAlert: async (alertId, updates) => {
    try {
      const { data } = await alertsApi.updateAlert(alertId, updates);
      set((state) => ({
        alerts: state.alerts.map((a) =>
          a.alert_id === alertId ? data : a
        ),
        selectedAlert:
          state.selectedAlert?.alert_id === alertId ? data : state.selectedAlert,
      }));
      toast.success('Alert updated');
    } catch (error) {
      toast.error('Failed to update alert');
    }
  },

  deleteAlert: async (alertId) => {
    try {
      await alertsApi.deleteAlert(alertId);
      set((state) => ({
        alerts: state.alerts.filter((a) => a.alert_id !== alertId),
      }));
      toast.success('Alert deleted');
    } catch (error) {
      toast.error('Failed to delete alert');
    }
  },

  fetchRules: async () => {
    try {
      const { data } = await alertsApi.getRules();
      set({ rules: data });
    } catch (error) {
      console.error('Failed to fetch rules:', error);
    }
  },

  createRule: async (ruleData) => {
    try {
      const { data } = await alertsApi.createRule(ruleData);
      set((state) => ({ rules: [...state.rules, data] }));
      toast.success('Rule created');
      return true;
    } catch (error) {
      toast.error('Failed to create rule');
      return false;
    }
  },

  addRealtimeAlert: (alert) => {
    set((state) => ({
      alerts: [alert, ...state.alerts].slice(0, 200),
    }));
    if (alert.severity === 'critical' || alert.severity === 'high') {
      toast.error(`[${alert.severity.toUpperCase()}] ${alert.title}`, {
        duration: 8000,
      });
    }
  },
}));
