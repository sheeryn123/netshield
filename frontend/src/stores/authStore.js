import { create } from 'zustand';
import { authApi } from '../api/auth';
import toast from 'react-hot-toast';

export const useAuthStore = create((set, get) => ({
  user: null,
  isAuthenticated: !!localStorage.getItem('access_token'),
  loading: false,

  login: async (username, password) => {
    set({ loading: true });
    try {
      const { data } = await authApi.login(username, password);
      localStorage.setItem('access_token', data.access_token);
      localStorage.setItem('refresh_token', data.refresh_token);
      set({ user: data.user, isAuthenticated: true, loading: false });
      toast.success(`Welcome back, ${data.user.username}`);
      return true;
    } catch (error) {
      set({ loading: false });
      const msg = error.response?.data?.detail || 'Login failed';
      toast.error(msg);
      return false;
    }
  },

  register: async (userData) => {
    set({ loading: true });
    try {
      const { data } = await authApi.register(userData);
      localStorage.setItem('access_token', data.access_token);
      localStorage.setItem('refresh_token', data.refresh_token);
      set({ user: data.user, isAuthenticated: true, loading: false });
      toast.success('Account created successfully');
      return true;
    } catch (error) {
      set({ loading: false });
      const msg = error.response?.data?.detail || 'Registration failed';
      toast.error(msg);
      return false;
    }
  },

  logout: () => {
    localStorage.removeItem('access_token');
    localStorage.removeItem('refresh_token');
    set({ user: null, isAuthenticated: false });
    toast.success('Logged out');
  },

  fetchUser: async () => {
    try {
      const { data } = await authApi.getMe();
      set({ user: data, isAuthenticated: true });
    } catch {
      get().logout();
    }
  },

  initialize: async () => {
    const token = localStorage.getItem('access_token');
    if (token) {
      await get().fetchUser();
    }
  },
}));
