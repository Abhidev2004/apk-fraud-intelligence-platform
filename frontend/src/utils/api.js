import axios from 'axios';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8001';

const api = axios.create({
  baseURL: API_BASE,
  timeout: 30000,
  headers: { 'Content-Type': 'application/json' },
});

// Response interceptor — unwrap ApiResponse wrapper
api.interceptors.response.use(
  (res) => res,
  (err) => {
    const msg = err.response?.data?.detail || err.message || 'API error';
    return Promise.reject(new Error(msg));
  }
);

// ── APK endpoints ────────────────────────────────────────────────────────

export const uploadAPK = (formData, onProgress) =>
  api.post('/api/apk/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    onUploadProgress: (e) => onProgress && onProgress(Math.round((e.loaded * 100) / e.total)),
  });

export const getAPKStatus  = (sha256) => api.get(`/api/apk/${sha256}/status`);
export const getAPKReport  = (sha256) => api.get(`/api/apk/${sha256}/report`);
export const getAPKExplain = (sha256, audience = 'investigator') =>
  api.get(`/api/apk/${sha256}/explain`, { params: { audience } });
export const listAPKs = (params) => api.get('/api/apk/list', { params });

// ── Dashboard stats ──────────────────────────────────────────────────────

export const getDashboardStats = () => api.get('/api/dashboard/stats');

// ── Campaigns ────────────────────────────────────────────────────────────

export const listCampaigns    = (params) => api.get('/api/campaigns', { params });
export const getCampaign      = (id)     => api.get(`/api/campaigns/${id}`);
export const getCampaignAPKs  = (id)     => api.get(`/api/campaigns/${id}/apks`);

// ── Graph ────────────────────────────────────────────────────────────────

export const getGraphOverview = () => api.get('/api/graph/overview');
export const getAPKGraph      = (sha256) => api.get(`/api/graph/apk/${sha256}`);

// ── Alerts ───────────────────────────────────────────────────────────────

export const listAlerts  = (params) => api.get('/api/alerts', { params });
export const ackAlert    = (id)     => api.patch(`/api/alerts/${id}/acknowledge`);

// ── Golden Master ────────────────────────────────────────────────────────

export const listGoldenMaster    = ()      => api.get('/api/golden-master');
export const addGoldenMaster     = (data)  => api.post('/api/golden-master', data);
export const removeGoldenMaster  = (sha256)=> api.delete(`/api/golden-master/${sha256}`);

// ── Export / Report ───────────────────────────────────────────────────────

/**
 * Download campaign IOCs as a file.
 * fmt: 'csv' | 'json' | 'txt' | 'stix2' | 'html'
 */
export const downloadCampaignIOCs = (campaignId, fmt = 'csv') => {
  const url = `${API_BASE}/api/campaigns/${campaignId}/export?fmt=${fmt}`;
  const link = document.createElement('a');
  link.href = url;
  link.download = `campaign-${campaignId}-iocs.${fmt === 'stix2' ? 'json' : fmt}`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
};

/**
 * Open the HTML threat intelligence report in a new tab.
 */
export const openCampaignReport = (campaignId) => {
  window.open(`${API_BASE}/api/campaigns/${campaignId}/report`, '_blank');
};

/**
 * Download APK IOCs as a file.
 * fmt: 'csv' | 'json' | 'txt'
 */
export const downloadAPKIOCs = (sha256, fmt = 'csv') => {
  const url = `${API_BASE}/api/apk/${sha256}/export?fmt=${fmt}`;
  const link = document.createElement('a');
  link.href = url;
  link.download = `${sha256.slice(0, 12)}-iocs.${fmt}`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
};

/**
 * Trigger a real-time campaign simulation that streams nodes into Neo4j.
 */
export const simulateCampaign = () => {
  return api.post('/api/graph/simulate-campaign');
};

export default api;
