import client from './client';

export const alertsApi = {
  getAlerts: (params = {}) =>
    client.get('/alerts', { params }),

  getAlert: (alertId) =>
    client.get(`/alerts/${alertId}`),

  createAlert: (data) =>
    client.post('/alerts', data),

  updateAlert: (alertId, data) =>
    client.patch(`/alerts/${alertId}`, data),

  deleteAlert: (alertId) =>
    client.delete(`/alerts/${alertId}`),

  getSummary: (hours = 24) =>
    client.get('/alerts/summary', { params: { hours } }),

  getRules: () =>
    client.get('/alerts/rules/list'),

  createRule: (data) =>
    client.post('/alerts/rules', data),

  deleteRule: (ruleId) =>
    client.delete(`/alerts/rules/${ruleId}`),
};
