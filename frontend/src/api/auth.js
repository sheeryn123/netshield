import client from './client';

export const authApi = {
  login: (username, password) =>
    client.post('/auth/login', { username, password }),

  register: (data) =>
    client.post('/auth/register', data),

  refresh: (refreshToken) =>
    client.post('/auth/refresh', { refresh_token: refreshToken }),

  getMe: () =>
    client.get('/auth/me'),

  updateMe: (data) =>
    client.patch('/auth/me', null, { params: data }),
};
