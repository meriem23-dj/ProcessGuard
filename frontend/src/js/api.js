/**
 * ProcessGuard - Frontend API Client
 * Gère l'ensemble des communications HTTP REST avec le backend Flask (127.0.0.1:5000).
 * Fournit une tolérance aux pannes avec fallback si le serveur est en cours de boot.
 */

const API = {
  BASE_URL: 'http://127.0.0.1:5000/api',
  isOnline: false,

  async request(endpoint, options = {}) {
    const url = `${this.BASE_URL}${endpoint}`;
    const defaultHeaders = {
      'Accept': 'application/json',
      'Content-Type': 'application/json'
    };

    try {
      const response = await fetch(url, {
        ...options,
        headers: {
          ...defaultHeaders,
          ...(options.headers || {})
        }
      });

      if (!response.ok) {
        const errorBody = await response.json().catch(() => ({}));
        throw new Error(errorBody.error || `HTTP ${response.status}`);
      }

      this.isOnline = true;
      return await response.json();
    } catch (err) {
      this.isOnline = false;
      console.warn(`[ProcessGuard API] Requête vers ${endpoint} échouée :`, err.message);
      throw err;
    }
  },

  // 1. Healthcheck
  async checkHealth() {
    try {
      const res = await this.request('/health');
      return res.status === 'healthy';
    } catch (_) {
      return false;
    }
  },

  // 2. Synthèse Dashboard
  async getDashboard(scope = 'test') {
    return await this.request(`/monitoring/dashboard?scope=${scope}`);
  },

  // 3. Métriques Télémétrie
  async getMetrics() {
    return await this.request('/monitoring/metrics');
  },

  // 3b. Historique glissant CPU + RAM (60 points × 2 s)
  async getMetricsHistory() {
    return await this.request('/monitoring/history');
  },

  // 4. Liste des Processus
  async getProcesses(filter = 'all', limit = 50, scope = 'test') {
    return await this.request(`/processes?filter=${filter}&limit=${limit}&scope=${scope}`);
  },

  // 4b. Groupes de processus par PGID
  async getProcessGroups() {
    return await this.request('/processes/groups');
  },

  async stopProcessGroup(pgid) {
    return await this.request(`/processes/groups/${pgid}/stop`, { method: 'POST' });
  },

  async killProcessGroup(pgid) {
    return await this.request(`/processes/groups/${pgid}/kill`, { method: 'POST' });
  },

  // 5. Arborescence Processus
  async getProcessTree(rootPid = 1, scope = 'test') {
    return await this.request(`/processes/tree?root_pid=${rootPid}&scope=${scope}`);
  },

  // 6. Signaux de contrôle Processus
  async stopProcess(pid) {
    return await this.request(`/processes/${pid}/stop`, { method: 'POST' });
  },

  async interruptProcess(pid) {
    return await this.request(`/processes/${pid}/interrupt`, { method: 'POST' });
  },

  async restartProcess(pid) {
    return await this.request(`/processes/${pid}/restart`, { method: 'POST' });
  },

  async killProcess(pid) {
    return await this.request(`/processes/${pid}/kill`, { method: 'POST' });
  },

  async suspendProcess(pid) {
    return await this.request(`/processes/${pid}/suspend`, { method: 'POST' });
  },

  async resumeProcess(pid) {
    return await this.request(`/processes/${pid}/resume`, { method: 'POST' });
  },

  // 7. Sécurité & Confinement
  async isolateProcess(pid) {
    return await this.request('/security/isolate', {
      method: 'POST',
      body: JSON.stringify({ pid })
    });
  },

  async getAlerts() {
    return await this.request('/security/alerts');
  },

  async getSecurityMatrix() {
    return await this.request('/security/matrix');
  },

  // 8. Configuration
  async getConfig() {
    return await this.request('/config');
  },

  async saveConfig(configData) {
    return await this.request('/config', {
      method: 'POST',
      body: JSON.stringify(configData)
    });
  },

  // 9. Logs & Audit
  async getLogs(level = 'all', limit = 100) {
    return await this.request(`/logs?level=${level}&limit=${limit}`);
  },

  // 10. Flotte de Démonstration de Test
  async startDemoFleet() {
    return await this.request('/demo/start', { method: 'POST' });
  },

  async stopDemoFleet() {
    return await this.request('/demo/stop', { method: 'POST' });
  },

  async getDemoStatus() {
    return await this.request('/demo/status');
  }
};

// Export global pour être consommé par dashboard.js
window.ProcessGuardAPI = API;
