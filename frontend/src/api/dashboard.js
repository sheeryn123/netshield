import client from './client';

export const dashboardApi = {
  getStats: (hours = 24) =>
    client.get('/dashboard/stats', { params: { hours } }),

  uploadPcap: (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return client.post('/pcap/upload', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 120000,
    });
  },

  getPcapFiles: () =>
    client.get('/pcap/files'),

  healthCheck: () =>
    client.get('/health'),
};
