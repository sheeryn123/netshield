import { create } from 'zustand';
import { trafficApi } from '../api/traffic';
import { dashboardApi } from '../api/dashboard';

export const useTrafficStore = create((set, get) => ({
  packets: [],
  flows: [],
  stats: null,
  protocols: [],
  dashboardStats: null,
  loading: false,
  totalPackets: 0,
  currentPage: 1,
  pageSize: 50,
  livePackets: [],

  fetchPackets: async (params = {}) => {
    set({ loading: true });
    try {
      const { data } = await trafficApi.getPackets({
        page: get().currentPage,
        page_size: get().pageSize,
        ...params,
      });
      set({
        packets: data.records,
        totalPackets: data.total,
        loading: false,
      });
    } catch (error) {
      set({ loading: false });
      console.error('Failed to fetch packets:', error);
    }
  },

  fetchFlows: async (params = {}) => {
    set({ loading: true });
    try {
      const { data } = await trafficApi.getFlows(params);
      set({ flows: data, loading: false });
    } catch (error) {
      set({ loading: false });
      console.error('Failed to fetch flows:', error);
    }
  },

  fetchStats: async (hours = 24) => {
    try {
      const { data } = await trafficApi.getStats(hours);
      set({ stats: data });
    } catch (error) {
      console.error('Failed to fetch stats:', error);
    }
  },

  fetchProtocols: async (hours = 24) => {
    try {
      const { data } = await trafficApi.getProtocolDistribution(hours);
      set({ protocols: data });
    } catch (error) {
      console.error('Failed to fetch protocols:', error);
    }
  },

  fetchDashboardStats: async (hours = 24) => {
    try {
      const { data } = await dashboardApi.getStats(hours);
      set({ dashboardStats: data });
    } catch (error) {
      console.error('Failed to fetch dashboard stats:', error);
    }
  },

  setPage: (page) => set({ currentPage: page }),
  setPageSize: (size) => set({ pageSize: size }),

  addLivePacket: (packet) => {
    set((state) => ({
      livePackets: [packet, ...state.livePackets].slice(0, 200),
    }));
  },

  clearLivePackets: () => set({ livePackets: [] }),
}));
