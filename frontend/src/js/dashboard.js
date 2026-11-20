/**
 * ProcessGuard - Dashboard Interactions & Real-Time Backend Interconnection
 * Connecté au backend Flask (127.0.0.1:5000) via ProcessGuardAPI (api.js).
 */

document.addEventListener('DOMContentLoaded', () => {
  const API = window.ProcessGuardAPI;

  // =========================================================================
  // 1. Sidebar Expansion Toggle ("Agrandir le menu" / "Réduire le menu")
  // =========================================================================
  const sidebarSizer = document.getElementById('sidebarSizer');
  const btnToggleSidebar = document.getElementById('btnToggleSidebar');
  const iconPanelOpen = document.getElementById('iconPanelOpen');
  const iconPanelClose = document.getElementById('iconPanelClose');
  const lblToggleSidebar = document.getElementById('lblToggleSidebar');
  const tooltipToggleSidebar = document.getElementById('tooltipToggleSidebar');

  if (btnToggleSidebar && sidebarSizer) {
    btnToggleSidebar.addEventListener('click', () => {
      const isExpanded = sidebarSizer.classList.toggle('expanded');
      
      if (iconPanelOpen && iconPanelClose) {
        iconPanelOpen.style.display = isExpanded ? 'none' : 'block';
        iconPanelClose.style.display = isExpanded ? 'block' : 'none';
      }

      const txt = isExpanded ? 'Réduire le menu' : 'Agrandir le menu';
      if (lblToggleSidebar) lblToggleSidebar.textContent = txt;
      if (tooltipToggleSidebar) tooltipToggleSidebar.textContent = txt;
      btnToggleSidebar.setAttribute('aria-expanded', isExpanded);
    });
  }

  // =========================================================================
  // 2. Navigation Tab Switching (Dashboard, Processes, Configuration, Logs, Security)
  // =========================================================================
  const navButtons = document.querySelectorAll('.sidebar-nav .nav-btn');
  const viewPanels = document.querySelectorAll('.view-panel');
  const pageTitle = document.getElementById('pageTitle');
  const pageSubtitle = document.getElementById('pageSubtitle');

  const viewHeaders = {
    dashboard: {
      title: 'ProcessGuard Dashboard',
      subtitle: 'Supervision sécurisée de vos processus en temps réel'
    },
    processes: {
      title: 'Gestion des Processus',
      subtitle: 'Contrôle, inspection de la hiérarchie et signaux en direct'
    },
    configuration: {
      title: 'Configuration ProcessGuard',
      subtitle: 'Politiques de supervision, liste blanche des exécutables et seuils d\'alertes'
    },
    logs: {
      title: 'Journaux du superviseur (Logs)',
      subtitle: 'Flux continu des événements de surveillance, détections et signaux de contrôle'
    },
    security: {
      title: 'Centre de Détection & Sécurité',
      subtitle: 'Matrice des contrôles de sécurité et traitement des menaces détectées'
    }
  };

  let currentActiveView = 'dashboard';

  function switchView(viewName) {
    currentActiveView = viewName;

    navButtons.forEach(btn => {
      if (btn.getAttribute('data-view') === viewName) {
        btn.classList.add('active');
      } else {
        btn.classList.remove('active');
      }
    });

    viewPanels.forEach(panel => {
      if (panel.id === `view-${viewName}`) {
        panel.classList.add('active-view');
      } else {
        panel.classList.remove('active-view');
      }
    });

    if (viewHeaders[viewName] && pageTitle && pageSubtitle) {
      pageTitle.textContent = viewHeaders[viewName].title;
      pageSubtitle.textContent = viewHeaders[viewName].subtitle;
    }

    // Déclenchement d'un rechargement spécifique si vue particulière
    if (viewName === 'processes') {
      loadProcessesTable();
    } else if (viewName === 'logs') {
      loadLogs();
    }
  }

  navButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      const targetView = btn.getAttribute('data-view');
      if (targetView) switchView(targetView);
    });
  });

  const kpiCardSecurity = document.getElementById('kpiCardSecurity');
  if (kpiCardSecurity) {
    kpiCardSecurity.addEventListener('click', () => switchView('security'));
  }

  // =========================================================================
  // 3. Backend Interconnection & Real-time Live Polling
  // =========================================================================
  const backendStatusPill = document.getElementById('backendStatusPill');
  const backendStatusText = document.getElementById('backendStatusText');
  const kpiActiveProc = document.getElementById('kpiActiveProc');
  const kpiCpu = document.getElementById('kpiCpu');
  const procTableBody = document.getElementById('procTableBody');
  const fullProcTableBody = document.getElementById('fullProcTableBody');

  function updateBackendStatus(online) {
    if (!backendStatusPill || !backendStatusText) return;
    if (online) {
      backendStatusPill.className = 'backend-pill online';
      backendStatusText.textContent = 'Backend Connecté (Flask:5000)';
    } else {
      backendStatusPill.className = 'backend-pill offline';
      backendStatusText.textContent = 'Mode Local (Reconnexion...)';
    }
  }

  // Rendu des lignes de processus dans le tableau Dashboard
  function renderDashboardTable(processes) {
    if (!procTableBody || !processes || processes.length === 0) return;
    procTableBody.innerHTML = processes.slice(0, 5).map(p => {
      const isSafe = p.status === 'safe';
      const cpuWidth = Math.min(100, (p.cpu || 1) * 4);
      return `
        <tr>
          <td class="name">${escapeHtml(p.name)}</td>
          <td class="pid">${p.pid}</td>
          <td>
            <div class="cpu-cell">
              <div class="cpu-track"><div class="cpu-fill" style="width: ${cpuWidth}%;"></div></div>
              <span>${p.cpu}%</span>
            </div>
          </td>
          <td>${p.ram}</td>
          <td><span class="${isSafe ? 'status-safe' : 'status-alert'}">${escapeHtml(p.status_label || (isSafe ? 'Sécurisé' : 'Suspect'))}</span></td>
        </tr>
      `;
    }).join('');
  }

  // Rendu de la vue Processes détaillée
  function renderFullProcessesTable(processes) {
    if (!fullProcTableBody || !processes) return;
    fullProcTableBody.innerHTML = processes.map(p => {
      const isSafe = p.status === 'safe';
      return `
        <tr data-status="${p.status}">
          <td class="name"><b>${escapeHtml(p.name)}</b></td>
          <td class="pid">${p.pid}</td>
          <td class="pid">${p.ppid || 1}</td>
          <td>${p.cpu}%</td>
          <td>${p.ram}</td>
          <td><span class="${isSafe ? 'status-safe' : 'status-alert'}">${escapeHtml(p.status_label || (isSafe ? 'Sécurisé' : 'Suspect'))}</span></td>
          <td style="text-align: right;">
            <button class="btn-action-sm btn-action-restart" onclick="window.handleProcessAction('restart', ${p.pid}, '${escapeHtml(p.name)}')">Redémarrer</button>
            <button class="btn-action-sm btn-action-stop" onclick="window.handleProcessAction('stop', ${p.pid}, '${escapeHtml(p.name)}')">Arrêter</button>
            ${!isSafe ? `<button class="btn-action-sm btn-action-stop" style="background:#FD6E88; color:#fff;" onclick="window.handleProcessAction('isolate', ${p.pid}, '${escapeHtml(p.name)}')">Isoler</button>` : ''}
          </td>
        </tr>
      `;
    }).join('');
  }

  // Boucle de polling principale
  async function pollDashboardData() {
    if (!API) return;

    try {
      const res = await API.getDashboard();
      if (res && res.success && res.data) {
        updateBackendStatus(true);
        const data = res.data;

        // Mise à jour des KPI
        if (kpiActiveProc && data.kpis) {
          kpiActiveProc.textContent = data.kpis.active_processes || 248;
        }
        if (kpiCpu && data.kpis) {
          kpiCpu.innerHTML = `${data.kpis.cpu_percent}<span class="kpi-unit">%</span>`;
        }

        // Mise à jour des tableaux
        if (data.top_processes) {
          renderDashboardTable(data.top_processes);
          if (currentActiveView === 'processes' && (!fullProcTableBody || fullProcTableBody.children.length === 0)) {
            renderFullProcessesTable(data.top_processes);
          }
        }

        const ts = document.querySelector('.proc-card-top .ts');
        if (ts) ts.textContent = 'En direct du superviseur (0s)';
      }
    } catch (_) {
      updateBackendStatus(false);
    }
  }

  // Chargement spécifique de la liste complète des processus
  async function loadProcessesTable() {
    if (!API) return;
    try {
      const res = await API.getProcesses('all', 30);
      if (res && res.success && res.processes) {
        renderFullProcessesTable(res.processes);
      }
    } catch (_) {}
  }

  // Chargement des logs
  async function loadLogs(level = 'all') {
    if (!API) return;
    const logsTerminal = document.getElementById('logsTerminal');
    if (!logsTerminal) return;

    try {
      const res = await API.getLogs(level, 50);
      if (res && res.success && res.logs && res.logs.length > 0) {
        logsTerminal.innerHTML = res.logs.map(l => {
          const lvl = (l.level || 'INFO').toLowerCase();
          const tagClass = lvl.includes('crit') ? 'crit' : lvl.includes('warn') ? 'warn' : 'info';
          return `
            <div class="log-line" data-level="${lvl}">
              <span class="log-time">${l.timestamp || '[Auto]'}</span>
              <span class="log-tag ${tagClass}">${l.level}</span>
              <span class="log-msg">${escapeHtml(l.message)}</span>
            </div>
          `;
        }).join('');
        logsTerminal.scrollTop = logsTerminal.scrollHeight;
      }
    } catch (_) {}
  }

  // Actions de contrôle sur les processus (exposées globalement)
  window.handleProcessAction = async function(action, pid, name) {
    if (!API) return;
    try {
      if (action === 'stop') {
        const res = await API.stopProcess(pid);
        showToast(res.message || `Signal SIGTERM envoyé à ${name} (${pid})`);
      } else if (action === 'restart') {
        const res = await API.restartProcess(pid);
        showToast(res.message || `Redémarrage orchestré pour ${name} (${pid})`);
      } else if (action === 'kill') {
        const res = await API.killProcess(pid);
        showToast(res.message || `Signal SIGKILL forcé envoyé au PID ${pid}`);
      } else if (action === 'isolate') {
        const res = await API.isolateProcess(pid);
        showToast(res.message || `Processus ${name} (${pid}) immédiatement isolé et gelé.`);
      }
      setTimeout(pollDashboardData, 600);
    } catch (err) {
      showToast(`Erreur : ${err.message}`, true);
    }
  };

  // Toast notification visuelle
  function showToast(message, isError = false) {
    let toast = document.getElementById('pgToast');
    if (!toast) {
      toast = document.createElement('div');
      toast.id = 'pgToast';
      toast.style.cssText = `
        position: fixed;
        bottom: 2rem;
        right: 2rem;
        background: var(--navy);
        color: #ffffff;
        padding: 0.75rem 1.25rem;
        border-radius: 9999px;
        box-shadow: 0 10px 25px rgba(7, 45, 105, 0.4);
        font-size: 0.875rem;
        font-weight: 600;
        z-index: 1000;
        transition: opacity 0.3s ease, transform 0.3s ease;
        opacity: 0;
        transform: translateY(10px);
        pointer-events: none;
      `;
      document.body.appendChild(toast);
    }

    toast.style.background = isError ? 'var(--primary)' : 'var(--navy)';
    toast.textContent = message;
    toast.style.opacity = '1';
    toast.style.transform = 'translateY(0)';

    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(10px)';
    }, 3200);
  }

  function escapeHtml(text) {
    if (!text) return '';
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // =========================================================================
  // 4. Search Filter
  // =========================================================================
  const searchInput = document.getElementById('searchInput');
  if (searchInput) {
    searchInput.addEventListener('input', (e) => {
      const q = e.target.value.toLowerCase().trim();
      const filterTbody = (tbody) => {
        if (!tbody) return;
        tbody.querySelectorAll('tr').forEach(row => {
          row.style.display = row.textContent.toLowerCase().includes(q) ? '' : 'none';
        });
      };
      filterTbody(procTableBody);
      filterTbody(fullProcTableBody);
    });
  }

  // =========================================================================
  // 5. Initialisation & Polling Interval (2.5s)
  // =========================================================================
  pollDashboardData();
  setInterval(pollDashboardData, 2500);

  const btnRefresh = document.getElementById('btnRefreshProcesses');
  if (btnRefresh) {
    btnRefresh.addEventListener('click', () => {
      loadProcessesTable();
      showToast('Liste des processus actualisée.');
    });
  }
});
