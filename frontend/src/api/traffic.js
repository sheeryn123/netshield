import client from './client';

export const trafficApi = {
  getPackets: (params = {}) =>
    client.get('/traffic/packets', { params }),

  getPacket: (id) =>
    client.get(`/traffic/packets/${id}`),

  getFlows: (params = {}) =>
    client.get('/traffic/flows', { params }),

  getFlow: (flowId) =>
    client.get(`/traffic/flows/${flowId}`),

  getProtocolDistribution: (hours = 24) =>
    client.get('/traffic/protocols', { params: { hours } }),

  getStats: (hours = 24) =>
    client.get('/traffic/stats', { params: { hours } }),
};
