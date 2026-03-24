import client from './client';

export const threatsApi = {
  getEvents: (params = {}) =>
    client.get('/threats/events', { params }),

  getEvent: (id) =>
    client.get(`/threats/events/${id}`),

  getStats: (hours = 24) =>
    client.get('/threats/stats', { params: { hours } }),

  getIntel: (params = {}) =>
    client.get('/threats/intel', { params }),

  createIntel: (data) =>
    client.post('/threats/intel', data),

  deleteIntel: (id) =>
    client.delete(`/threats/intel/${id}`),
};
