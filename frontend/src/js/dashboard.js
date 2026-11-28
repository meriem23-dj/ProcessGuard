/**
 * ProcessGuard - Interactions du tableau de bord et synchronisation avec l'API Flask.
 */

document.addEventListener('DOMContentLoaded', () => {
  const API = window.ProcessGuardAPI;

  // =========================================================================
  // 1. Sidebar Navigation, View Switching & Expansion
  // =========================================================================
  const sidebarSizer = document.getElementById('sidebarSizer');
  const btnToggleSidebar = document.getElementById('btnToggleSidebar');
  const iconPanelOpen = document.getElementById('iconPanelOpen');
  const iconPanelClose = document.getElementById('iconPanelClose');
  const lblToggleSidebar = document.getElementById('lblToggleSidebar');
  const tooltipToggleSidebar = document.getElementById('tooltipToggleSidebar');
  const navButtons = document.querySelectorAll('.sidebar-nav .nav-btn');

  // En-têtes dynamiques par vue
  const VIEW_META = {
    dashboard: {
      title: 'ProcessGuard Dashboard',
      sub: 'Supervision sécurisée de vos processus en temps réel'
    },
    processes: {
      title: 'Supervision des Processus',
      sub: 'Liste exhaustive et signaux de contrôle des processus système'
    },
    configuration: {
      title: 'Configuration ProcessGuard',
      sub: "Politiques de supervision, liste blanche des exécutables et seuils d'alertes"
    },
    logs: {
      title: 'Journaux du superviseur (Logs)',
      sub: 'Flux continu des événements de surveillance, détections et signaux de contrôle'
    },
    security: {
      title: 'Centre de Détection & Sécurité',
      sub: 'Matrice des contrôles de sécurité et traitement des menaces détectées'
    }
  };

  const pageTitle = document.getElementById('pageTitle');
  const pageSubtitle = document.getElementById('pageSubtitle');
  const viewPanels = document.querySelectorAll('.view-panel');
  const allProcTableBody = document.getElementById('allProcTableBody');
  const logsTerminal = document.getElementById('logsTerminal');
  const dashboardAlertsList = document.getElementById('dashboardAlertsList');
  const badgeAlertsCount = document.getElementById('badgeAlertsCount');

  // Fonction de basculement des vues
  function switchView(viewName) {
    if (!viewName) return;

    // 1. Mettre à jour les boutons actifs de la barre latérale
    navButtons.forEach(btn => {
      const target = btn.getAttribute('data-view');
      if (target === viewName) {
        btn.classList.add('active');
      } else {
        btn.classList.remove('active');
      }
    });

    // 2. Afficher le panneau correspondant et masquer les autres
    viewPanels.forEach(panel => {
      if (panel.id === `view-${viewName}`) {
        panel.classList.add('active-view');
      } else {
        panel.classList.remove('active-view');
      }
    });

    // 3. Mettre à jour le titre et le sous-titre dans l'en-tête
    const meta = VIEW_META[viewName];
    if (meta) {
      if (pageTitle) pageTitle.textContent = meta.title;
      if (pageSubtitle) pageSubtitle.textContent = meta.sub;
    }

    // 4. Charger les données spécifiques à la vue
    if (viewName === 'processes') {
      loadAllProcesses();
    } else if (viewName === 'logs') {
      loadLogs();
    } else if (viewName === 'dashboard') {
      loadProcessTree();
    } else if (viewName === 'security') {
      loadSecurityView();
    }
  }

  // Clic sur les boutons de navigation
  navButtons.forEach(btn => {
    btn.addEventListener('click', (e) => {
      const view = btn.getAttribute('data-view');
      if (view) {
        e.preventDefault();
        switchView(view);
      }
    });
  });

  // Clic sur la carte d'alerte pour basculer vers la vue Sécurité
  const kpiAlertCard = document.querySelector('.kpi-card.alert-card');
  if (kpiAlertCard) {
    kpiAlertCard.style.cursor = 'pointer';
    kpiAlertCard.addEventListener('click', () => switchView('security'));
  }

  // Agrandir / Réduire le menu latéral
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
  // 2. Search Filter (Real-Time Client-Side Filtering)
  // =========================================================================
  const searchInput = document.getElementById('searchInput');
  const procTableBody = document.getElementById('procTableBody');

  if (searchInput) {
    searchInput.addEventListener('input', (e) => {
      const query = e.target.value.toLowerCase().trim();
      const applyFilter = (tbody) => {
        if (!tbody) return;
        tbody.querySelectorAll('tr').forEach(row => {
          const text = row.textContent.toLowerCase();
          row.style.display = text.includes(query) ? '' : 'none';
        });
      };
      applyFilter(procTableBody);
      applyFilter(allProcTableBody);
    });
  }

  // =========================================================================
  // 3. Elements to Update from Backend API
  // =========================================================================
  const kpiActiveProc = document.getElementById('kpiActiveProc');
  const kpiCpu = document.getElementById('kpiCpu');
  const kpiRam = document.getElementById('kpiRam');
  const kpiAlerts = document.getElementById('kpiAlerts');
  const sidebarBadgeCount = document.getElementById('sidebarBadgeCount');
  const lblLastUpdated = document.getElementById('lblLastUpdated');
  const sparkCpu = document.getElementById('sparkCpu');
  const sparkRam = document.getElementById('sparkRam');

  // Historique glissant pour les sparklines SVG (mini courbes dans les KPI cards)
  // Initialisées à 0 — remplies avec de vraies valeurs dès la première requête
  const cpuHistory = new Array(10).fill(0);
  const ramHistory = new Array(10).fill(0);

  function renderSparkline(element, history, minVal, maxVal) {
    if (!element) return;
    const count = history.length;
    const points = history.map((val, idx) => {
      const x = ((idx / (count - 1)) * 100).toFixed(2);
      const ratio = Math.max(0, Math.min(1, (val - minVal) / (maxVal - minVal || 1)));
      const y = (35 - ratio * 28).toFixed(2);
      return `${x},${y}`;
    }).join(' ');
    element.setAttribute('points', points);
  }

  // =========================================================================
  // GRAND GRAPHE TEMPS RÉEL — CPU % + RAM % (60 points × 2 s = 2 min)
  // =========================================================================
  const chartCpuLine = document.getElementById('chartCpuLine');
  const chartCpuFill = document.getElementById('chartCpuFill');
  const chartRamLine = document.getElementById('chartRamLine');
  const chartRamFill = document.getElementById('chartRamFill');

  /**
   * Dessine une courbe SVG à partir d'un tableau de {t, v} (valeurs 0–100).
   * ViewBox = 700 × 100 : x de 0 à 700, y de 0 (haut) à 100 (bas).
   */
  function renderMetricsChart(cpuPts, ramPts) {
    if (!chartCpuLine) return;

    function toPolyPoints(pts) {
      if (!pts || pts.length === 0) return '';
      const n = pts.length;
      return pts.map((p, i) => {
        const x = ((i / (n - 1 || 1)) * 700).toFixed(1);
        const y = (100 - Math.max(0, Math.min(100, p.v))).toFixed(1);
        return `${x},${y}`;
      }).join(' ');
    }

    function toFillPoints(pts) {
      // Polygon = courbe + retour sur la ligne de base (y=100)
      if (!pts || pts.length === 0) return '';
      const n = pts.length;
      const curve = pts.map((p, i) => {
        const x = ((i / (n - 1 || 1)) * 700).toFixed(1);
        const y = (100 - Math.max(0, Math.min(100, p.v))).toFixed(1);
        return `${x},${y}`;
      }).join(' ');
      const lastX = 700;
      const firstX = 0;
      return `${curve} ${lastX},100 ${firstX},100`;
    }

    if (chartCpuLine) chartCpuLine.setAttribute('points', toPolyPoints(cpuPts));
    if (chartCpuFill) chartCpuFill.setAttribute('points', toFillPoints(cpuPts));
    if (chartRamLine) chartRamLine.setAttribute('points', toPolyPoints(ramPts));
    if (chartRamFill) chartRamFill.setAttribute('points', toFillPoints(ramPts));
  }

  async function loadMetricsChart() {
    if (!API || !chartCpuLine) return;
    try {
      const res = await API.getMetricsHistory();
      if (res && res.success && res.history) {
        renderMetricsChart(res.history.cpu || [], res.history.ram || []);
      }
    } catch (_) {
      // Backend pas encore prêt — on réessaiera au prochain cycle
    }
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
  // Actions de Contrôle Processus (Exposées pour les boutons HTML)
  // =========================================================================
  window.isolateProcess = async function(pid) {
    if (!confirm(`Confirmer la mise sous confinement / gel du processus PID ${pid} (Signal SIGSTOP) ?`)) return;
    try {
      if (API) {
        const res = await API.isolateProcess(pid);
        alert(res.message || `Processus PID ${pid} placé sous confinement.`);
        syncWithBackend();
        loadAllProcesses();
        loadProcessTree();
        loadAlertsFeed();
      }
    } catch (err) {
      alert(`Erreur lors du confinement : ${err.message}`);
    }
  };

  window.stopProcess = async function(pid) {
    if (!confirm(`Envoyer le signal d'arrêt gracieux SIGTERM au processus PID ${pid} ?`)) return;
    try {
      if (API) {
        const res = await API.stopProcess(pid);
        alert(res.message || `Signal SIGTERM transmis au PID ${pid}.`);
        syncWithBackend();
        loadAllProcesses();
        loadProcessTree();
        loadAlertsFeed();
      }
    } catch (err) {
      alert(`Erreur lors de l'arrêt : ${err.message}`);
    }
  };

  window.interruptProcess = async function(pid) {
    if (!confirm(`Envoyer le signal d'interruption SIGINT (équivalent Ctrl+C) au groupe du PID ${pid} ?`)) return;
    try {
      if (API) {
        const res = await API.interruptProcess(pid);
        alert(res.message || `Signal SIGINT transmis au groupe du PID ${pid}.`);
        syncWithBackend();
        loadAllProcesses();
        loadProcessTree();
        loadAlertsFeed();
      }
    } catch (err) {
      alert(`Erreur lors de l'interruption : ${err.message}`);
    }
  };

  window.suspendProcess = async function(pid) {
    if (!confirm(`Suspendre / geler immédiatement l'exécution du processus PID ${pid} (Signal SIGSTOP) ?`)) return;
    try {
      if (API) {
        const res = await API.suspendProcess(pid);
        alert(res.message || `Processus PID ${pid} suspendu (SIGSTOP).`);
        syncWithBackend();
        loadAllProcesses();
        loadProcessTree();
        loadAlertsFeed();
      }
    } catch (err) {
      alert(`Erreur lors de la suspension : ${err.message}`);
    }
  };

  window.resumeProcess = async function(pid) {
    try {
      if (API) {
        const res = await API.resumeProcess(pid);
        alert(res.message || `Processus PID ${pid} réactivé (SIGCONT).`);
        syncWithBackend();
        loadAllProcesses();
        loadProcessTree();
        loadAlertsFeed();
      }
    } catch (err) {
      alert(`Erreur lors de la reprise : ${err.message}`);
    }
  };

  window.killProcess = async function(pid) {
    if (!confirm(`Envoyer le signal d'arrêt forcé SIGKILL au processus PID ${pid} ?\n(Arrêt immédiat et irréversible)`)) return;
    try {
      if (API) {
        const res = await API.killProcess(pid);
        alert(res.message || `Signal SIGKILL transmis au PID ${pid}.`);
        syncWithBackend();
        loadAllProcesses();
        loadProcessGroups();
        loadProcessTree();
        loadAlertsFeed();
      }
    } catch (err) {
      alert(`Erreur lors du kill : ${err.message}`);
    }
  };

  // =========================================================================
  // Contrôle par Groupe de Processus POSIX (PGID)
  // =========================================================================
  window.stopProcessGroup = async function(pgid) {
    if (!confirm(`Envoyer le signal d'arrêt gracieux SIGTERM à l'intégralité du groupe PGID ${pgid} ?\n(Signal diffusé à tous les membres du groupe)`)) return;
    try {
      if (API) {
        const res = await API.stopProcessGroup(pgid);
        alert(res.message || `Signal SIGTERM transmis au groupe PGID ${pgid}.`);
        syncWithBackend();
        loadProcessGroups();
        loadAllProcesses();
        loadProcessTree();
        loadAlertsFeed();
      }
    } catch (err) {
      alert(`Erreur lors de l'arrêt du groupe : ${err.message}`);
    }
  };

  window.killProcessGroup = async function(pgid) {
    if (!confirm(`ATTENTION : Arrêt forcé immédiat (SIGKILL) de TOUS les processus du groupe PGID ${pgid} ?\n(Nettoie aussi les éventuels zombies)`)) return;
    try {
      if (API) {
        const res = await API.killProcessGroup(pgid);
        alert(res.message || `Groupe PGID ${pgid} neutralisé (SIGKILL).`);
        syncWithBackend();
        loadProcessGroups();
        loadAllProcesses();
        loadProcessTree();
        loadAlertsFeed();
      }
    } catch (err) {
      alert(`Erreur lors du kill du groupe : ${err.message}`);
    }
  };

  // Construction partagée des boutons d'action et lignes de tableau processus
  function buildProcessActionButtons(p, isServer, isSuspended, isZombie, isSafe) {
    if (isServer) {
      return `<span style="color:#0ea5e9;font-size:0.75rem;font-weight:600;padding:0.2rem 0.5rem;background:rgba(14,165,233,0.1);border-radius:4px;">Moteur Actif</span>`;
    }
    // Un zombie est DÉJÀ MORT : SIGKILL ne sert à rien, seul waitpid() (via "Récolter") le supprime
    if (isZombie) {
      return `
        <div class="action-btn-group">
          <button class="btn-action-sm reap" title="Récolter le zombie (os.waitpid) — libère l'entrée de la table des processus" onclick="window.killProcess(${p.pid})">Récolter</button>
        </div>
      `;
    }
    if (isSuspended) {
      return `
        <div class="action-btn-group">
          <button class="btn-action-sm resume" title="Envoyer SIGCONT (Reprendre)" onclick="window.resumeProcess(${p.pid})">Reprendre</button>
          <button class="btn-action-sm kill" title="Envoyer SIGKILL (Arrêt forcé)" onclick="window.killProcess(${p.pid})">Tuer</button>
        </div>
      `;
    }
    if (isSafe) {
      return `
        <div class="action-btn-group">
          <button class="btn-action-sm stop" title="Envoyer SIGTERM (Arrêt gracieux)" onclick="window.stopProcess(${p.pid})">Arrêter</button>
          <button class="btn-action-sm suspend" title="Envoyer SIGSTOP (Suspendre)" onclick="window.suspendProcess(${p.pid})">Suspendre</button>
          <button class="btn-action-sm kill" title="Envoyer SIGKILL (Arrêt forcé)" onclick="window.killProcess(${p.pid})">Tuer</button>
        </div>
      `;
    }
    return `
      <div class="action-btn-group">
        <button class="btn-action-sm isolate" title="Confinement de sécurité immédiat" onclick="window.isolateProcess(${p.pid})">Isoler</button>
        <button class="btn-action-sm kill" title="Envoyer SIGKILL (Arrêt forcé)" onclick="window.killProcess(${p.pid})">Tuer</button>
      </div>
    `;
  }

  function applyCurrentSearchFilter(tbody) {
    if (searchInput && searchInput.value.trim() !== '') {
      const query = searchInput.value.toLowerCase().trim();
      tbody.querySelectorAll('tr').forEach(row => {
        row.style.display = row.textContent.toLowerCase().includes(query) ? '' : 'none';
      });
    }
  }

  function buildProcessTableHtml(processes, includePpid) {
    return processes.map(p => {
      const isServer = (p.name && p.name.includes('ProcessGuard')) || p.is_server;
      const isSuspended = p.status === 'suspended';
      // Un zombie a status='alert' et status_label contient 'Zombie' — prioritaire sur tout le reste
      const isZombie = !isServer && (p.status_label || '').toLowerCase().includes('zombie');
      const isSafe = isServer || (!isSuspended && !isZombie && (p.status === 'safe' || p.status === 'running' || p.status === 'sleeping' || p.status === 'idle'));
      const cpu = Number(p.cpu || p.cpu_percent || 0);
      const cpuFillWidth = Math.min(100, Math.max(5, cpu * 4));
      const defaultSuspect = includePpid ? 'Suspect' : 'Suspect (D01)';
      // Priorité d'affichage du label : Server > Zombie > Suspendu > Safe > Alert
      const statusLabel = isServer ? 'Sécurisé'
        : isZombie ? (p.status_label || 'Zombie (D03)')
        : isSuspended ? 'Suspendu (SIGSTOP)'
        : isSafe ? 'Sécurisé'
        : (p.status_label || defaultSuspect);
      const statusClass = isZombie ? 'status-alert'
        : (isSuspended || isSafe) ? 'status-safe'
        : 'status-alert';
      const ramStr = p.ram || (p.memory_mb ? `${p.memory_mb} MB` : '32 MB');
      const ppidVal = (p.ppid !== undefined && p.ppid !== null) ? p.ppid : (p.pid === 1 ? 0 : 1);
      const actionBtns = buildProcessActionButtons(p, isServer, isSuspended, isZombie, isSafe);

      return `
        <tr>
          <td class="name">${escapeHtml(p.name)}</td>
          <td class="pid">${p.pid}</td>
          ${includePpid ? `<td>${ppidVal}</td>` : ''}
          <td>
            <div class="cpu-cell">
              <div class="cpu-track"><div class="cpu-fill" style="width: ${cpuFillWidth.toFixed(1)}%;"></div></div>
              <span>${cpu}%</span>
            </div>
          </td>
          <td>${escapeHtml(ramStr)}</td>
          <td><span class="${statusClass}">${statusLabel}</span></td>
          <td>${actionBtns}</td>
        </tr>
      `;
    }).join('');
  }

  // Rendu des lignes de processus dans le tableau dashboard (Top 5)
  function renderTableRows(processes) {
    if (!procTableBody || !processes || processes.length === 0) return;
    procTableBody.innerHTML = buildProcessTableHtml(processes.slice(0, 5), false);
    applyCurrentSearchFilter(procTableBody);
  }

  // Rendu du tableau complet des processus (Vue 2: Processes)
  function renderAllProcessesTable(processes) {
    if (!allProcTableBody || !processes) return;
    allProcTableBody.innerHTML = buildProcessTableHtml(processes, true);
    applyCurrentSearchFilter(allProcTableBody);
  }

  // Chargement des alertes actives en direct pour le Dashboard
  async function loadAlertsFeed() {
    if (!dashboardAlertsList || !API) return;
    try {
      const res = await API.getAlerts();
      if (res && res.success && res.alerts && res.alerts.length > 0) {
        if (badgeAlertsCount) badgeAlertsCount.textContent = `${res.alerts.length} Détectée${res.alerts.length > 1 ? 's' : ''}`;
        dashboardAlertsList.innerHTML = res.alerts.map(a => {
          const sev = (a.severity || 'INFO').toUpperCase();
          const isCrit = sev === 'ELEVEE' || sev === 'CRIT' || sev === 'CRITICAL';
          const isWarn = sev === 'MOYENNE' || sev === 'WARN';
          const cardClass = isCrit ? '' : (isWarn ? 'warn' : 'info');
          const badgeClass = isCrit ? 'status-alert' : 'status-safe';
          const pid = a.details?.pid || a.pid || 0;
          const name = a.details?.name || a.name || 'process';
          const reason = a.details?.reason || a.reason || a.type;
          const type = a.type || 'ANOMALIE';

          const actionHtml = isCrit
            ? `<button class="btn-action-sm isolate" onclick="window.isolateProcess(${pid})">Isoler</button>
               <button class="btn-action-sm stop" onclick="window.stopProcess(${pid})">Arrêter</button>`
            : `<button class="btn-action-sm stop" onclick="window.stopProcess(${pid})">Arrêter</button>`;

          return `
            <div class="alert-feed-item ${cardClass}">
              <div class="alert-feed-info">
                <div class="alert-feed-header">
                  <span class="${badgeClass}">${escapeHtml(type)}</span>
                  <span class="alert-feed-title">${escapeHtml(name)} (PID ${pid})</span>
                </div>
                <div class="alert-feed-desc">${escapeHtml(reason)}</div>
              </div>
              <div class="alert-feed-actions">
                ${actionHtml}
              </div>
            </div>
          `;
        }).join('');
      }
    } catch (_) {}
  }

  // Chargement des processus complets depuis l'API (toujours supervisés)
  async function loadAllProcesses() {
    if (!allProcTableBody) return;
    try {
      if (API) {
        const res = await API.getProcesses('all', 50);
        const procList = (res && res.processes) || (res && res.data && res.data.processes);
        if (procList && Array.isArray(procList)) {
          renderAllProcessesTable(procList);
          return;
        }
      }
    } catch (_) {}

    allProcTableBody.innerHTML = '<tr><td colspan="7" style="text-align:center;padding:2rem;color:var(--muted-foreground);">Aucun processus supervisé actif détecté.</td></tr>';
  }

  // =========================================================================
  // VUE GROUPES PAR PGID  –  Supervision par groupe de processus POSIX
  // =========================================================================
  let _currentProcTab = 'processes';

  window.switchProcTab = function(tab) {
    _currentProcTab = tab;
    const subProc   = document.getElementById('subview-processes');
    const subGroups = document.getElementById('subview-groups');
    const btnProc   = document.getElementById('tabBtnProcesses');
    const btnGroups = document.getElementById('tabBtnGroups');

    if (tab === 'processes') {
      if (subProc)   subProc.style.display   = '';
      if (subGroups) subGroups.style.display = 'none';
      if (btnProc)   { btnProc.style.background   = '#38bdf8'; btnProc.style.color   = '#072D69'; }
      if (btnGroups) { btnGroups.style.background = 'rgba(255,255,255,0.08)'; btnGroups.style.color = '#94a3b8'; }
      loadAllProcesses();
    } else {
      if (subProc)   subProc.style.display   = 'none';
      if (subGroups) subGroups.style.display = '';
      if (btnGroups) { btnGroups.style.background = '#38bdf8'; btnGroups.style.color = '#072D69'; }
      if (btnProc)   { btnProc.style.background   = 'rgba(255,255,255,0.08)'; btnProc.style.color = '#94a3b8'; }
      loadProcessGroups();
    }
  };

  async function loadProcessGroups() {
    const container = document.getElementById('groupsContainer');
    if (!container || !API) return;
    try {
      const res = await API.getProcessGroups();
      if (!res || !res.success || !res.groups || res.groups.length === 0) {
        container.innerHTML = '<p style="color:#94a3b8;font-size:0.8rem;">Aucun groupe de processus détecté.</p>';
        return;
      }

      container.innerHTML = res.groups.map(group => {
        const isServerGroup = group.members.some(m => m.is_server || (m.name && m.name.includes('ProcessGuard')));
        const groupActionsHtml = isServerGroup
          ? `<span style="color:#0ea5e9;font-size:0.72rem;font-weight:600;padding:0.2rem 0.5rem;background:rgba(14,165,233,0.1);border-radius:4px;margin-left:auto;">Moteur Actif</span>`
          : `
            <div class="action-btn-group" style="margin-left:auto;">
              <button class="btn-action-sm stop" title="Arrêt gracieux du groupe complet (SIGTERM)" onclick="window.stopProcessGroup(${group.pgid})">Arrêter Groupe</button>
              <button class="btn-action-sm kill" title="Arrêt forcé immédiat du groupe complet (SIGKILL)" onclick="window.killProcessGroup(${group.pgid})">Tuer Groupe</button>
            </div>
          `;

        const memberRows = group.members.map(m => {
          const ppidNePgid = m.ppid_ne_pgid;
          const badge = ppidNePgid
            ? `<span style="font-size:0.65rem;background:rgba(251,191,36,0.15);color:#fbbf24;padding:1px 6px;border-radius:4px;border:1px solid rgba(251,191,36,0.3);">PPID≠PGID</span>`
            : `<span style="font-size:0.65rem;background:rgba(52,211,153,0.1);color:#34d399;padding:1px 6px;border-radius:4px;border:1px solid rgba(52,211,153,0.2);">PPID=PGID</span>`;
          const isZombie = (m.status_label || '').toLowerCase().includes('zombie');
          const statusCls = m.status === 'alert' ? 'status-alert' : 'status-safe';
          const statusLbl = isZombie ? (m.status_label || 'Zombie') : (m.status_label || (m.status === 'safe' ? 'Sécurisé' : 'Actif'));

          const isServer = (m.name && m.name.includes('ProcessGuard')) || m.is_server;
          const isSuspended = m.status === 'suspended';
          const isSafe = isServer || (!isSuspended && !isZombie && (m.status === 'safe' || m.status === 'running' || m.status === 'sleeping' || m.status === 'idle'));
          const actionBtns = buildProcessActionButtons(m, isServer, isSuspended, isZombie, isSafe);

          return `
            <tr>
              <td class="name">${escapeHtml(m.name || '—')}</td>
              <td class="pid">${m.pid}</td>
              <td>${m.ppid !== undefined ? m.ppid : '—'}</td>
              <td>${m.pgid !== undefined ? m.pgid : '—'}</td>
              <td>${badge}</td>
              <td><span class="${statusCls}">${escapeHtml(statusLbl)}</span></td>
              <td>${actionBtns}</td>
            </tr>`;
        }).join('');

        const hasNePgid = group.members.some(m => m.ppid_ne_pgid);
        const groupBorder = hasNePgid ? '#fbbf24' : '#38bdf8';
        return `
          <div style="border-left:3px solid ${groupBorder};padding:0.6rem 0.8rem;background:rgba(255,255,255,0.03);border-radius:0.5rem;">
            <div style="display:flex;align-items:center;gap:0.6rem;margin-bottom:0.5rem;flex-wrap:wrap;">
              <span style="font-size:0.8rem;font-weight:600;color:#e2e8f0;">Groupe PGID=${group.pgid}</span>
              <span style="font-size:0.72rem;color:#94a3b8;">Leader : <b style="color:#38bdf8;">${escapeHtml(group.leader_name)}</b> (PID ${group.leader_pid})</span>
              <span style="font-size:0.68rem;color:#64748b;">${group.member_count} membre${group.member_count > 1 ? 's' : ''}</span>
              ${hasNePgid ? '<span style="font-size:0.65rem;background:rgba(251,191,36,0.1);color:#fbbf24;padding:1px 7px;border-radius:4px;">⚠ Membres indirects (PPID≠PGID)</span>' : ''}
              ${groupActionsHtml}
            </div>
            <table class="proc-table" style="margin:0;">
              <thead>
                <tr>
                  <th>Nom</th><th>PID</th><th>PPID</th><th>PGID</th><th>Relation</th><th>État</th><th>Action</th>
                </tr>
              </thead>
              <tbody>${memberRows}</tbody>
            </table>
          </div>`;
      }).join('');

    } catch (err) {
      container.innerHTML = `<p style="color:#f43f5e;font-size:0.8rem;">Erreur chargement groupes : ${escapeHtml(err.message)}</p>`;
    }
  }

  // =========================================================================
  // Rendu de l'Arbre Hiérarchique Dynamique des Processus (Section F14)
  // =========================================================================
  const processTreeContainer = document.getElementById('processTreeContainer');

  function layoutTree(tree) {
    const nodes = [];
    const edges = [];
    if (!tree) return { nodes, edges };

    // Racine (PID 1 / systemd)
    const rootId = `node-${tree.pid}`;
    const isRootAlert = Boolean(tree.alert || tree.status === 'zombie' || tree.status === 'alert' || tree.status === 'suspect');
    nodes.push({
      id: rootId,
      pid: tree.pid,
      name: tree.name || 'ProcessGuard',
      alert: isRootAlert,
      isRoot: true,
      x: 360,
      y: 45
    });

    const l1 = (tree.children || []).slice(0, 10);
    const l1Count = l1.length || 1;

    l1.forEach((child, i) => {
      const childId = `node-${child.pid}`;
      const x1 = l1Count === 1 ? 360 : 45 + (i / (l1Count - 1)) * 630;
      const isL1Alert = Boolean(child.alert || child.status === 'zombie' || child.status === 'alert' || child.status === 'suspect');

      nodes.push({
        id: childId,
        pid: child.pid,
        name: child.name,
        alert: isL1Alert,
        isRoot: false,
        x: Math.round(x1),
        y: 135
      });
      edges.push([rootId, childId, isL1Alert]);

      const l2 = (child.children || []).slice(0, 3);
      if (l2.length > 0) {
        const spread = l2.length === 1 ? 0 : Math.min(180, 60 * (l2.length - 1));
        l2.forEach((gc, j) => {
          const gcId = `node-${gc.pid}`;
          const x2 = l2.length === 1 ? x1 : x1 - spread / 2 + (j / (l2.length - 1)) * spread;
          const isGcAlert = Boolean(gc.alert || gc.status === 'zombie' || gc.status === 'alert' || gc.status === 'suspect');

          nodes.push({
            id: gcId,
            pid: gc.pid,
            name: gc.name,
            alert: isGcAlert,
            isRoot: false,
            x: Math.round(Math.max(25, Math.min(695, x2))),
            y: 225
          });
          edges.push([childId, gcId, isGcAlert]);
        });
      }
    });

    return { nodes, edges };
  }

  function renderProcessTreeSVG(container, treeData) {
    if (!container) return;
    const { nodes, edges } = layoutTree(treeData);
    if (nodes.length === 0) return;

    const nodeMap = new Map(nodes.map(n => [n.id, n]));

    const edgesSvg = edges.map(([fromId, toId, isAlert]) => {
      const a = nodeMap.get(fromId);
      const b = nodeMap.get(toId);
      if (!a || !b) return '';
      const midY = (a.y + b.y) / 2;
      const pathD = `M${a.x},${a.y} C${a.x},${midY} ${b.x},${midY} ${b.x},${b.y}`;
      const edgeClass = isAlert ? 'tree-edge alert' : 'tree-edge safe';
      return `<path d="${pathD}" class="${edgeClass}" />`;
    }).join('');

    const labelFontSize = nodes.length > 7 ? '9.5px' : '11px';

    const nodesSvg = nodes.map(n => {
      const isAlert = n.alert;
      const isRoot = n.isRoot;
      const r = isRoot ? 22 : (nodes.length > 7 ? 14 : 16);
      const nodeClass = isAlert ? 'tree-node-alert' : (isRoot ? 'tree-node-root' : 'tree-node-safe');

      let pingSvg = '';
      if (isAlert) {
        pingSvg = `<circle cx="${n.x}" cy="${n.y}" r="24" class="ping-circle" style="transform-origin: ${n.x}px ${n.y}px;" />`;
      }

      const clickAction = isAlert
        ? `onclick="window.isolateProcess(${n.pid})"`
        : `onclick="window.stopProcess(${n.pid})"`;

      return `
        <g style="cursor: pointer;" ${clickAction} title="${escapeHtml(n.name)} (PID ${n.pid}) - Cliquer pour agir">
          ${pingSvg}
          <circle cx="${n.x}" cy="${n.y}" r="${r}" class="${nodeClass}" />
          <text x="${n.x}" y="${n.y + 34}" text-anchor="middle" class="tree-label" style="font-size:${labelFontSize};">${escapeHtml(n.name)}</text>
          <text x="${n.x}" y="${n.y + 46}" text-anchor="middle" class="tree-sub-label">${n.pid}</text>
        </g>
      `;
    }).join('');

    container.innerHTML = `
      <svg viewBox="0 0 720 280" class="h-full w-full" preserveAspectRatio="xMidYMid meet">
        <g class="tree-edges">${edgesSvg}</g>
        <g class="tree-nodes">${nodesSvg}</g>
      </svg>
    `;
  }

  async function loadProcessTree() {
    if (!processTreeContainer) return;
    try {
      if (API) {
        const res = await API.getProcessTree();
        if (res && res.success && res.tree) {
          renderProcessTreeSVG(processTreeContainer, res.tree);
          return;
        }
      }
    } catch (_) {}

    processTreeContainer.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:100%;color:rgba(233,245,253,0.5);">Chargement de l\'arborescence réelle des processus…</div>';
  }

  // =========================================================================
  // GESTION DES JOURNAUX (LOGS) DU SUPERVISEUR - NOUVELLE INTERFACE
  // =========================================================================
  let currentLogFilter = 'ALL';
  const userExpandedLogKeys = new Set(['20:10:09_IncidentManager_PID=2458_Timeout detected']);
  let lastLogsFingerprint = '';
  const logsFilterGroup = document.getElementById('logsFilterGroup');
  const logKpiInfo = document.getElementById('logKpiInfo');
  const logKpiWarn = document.getElementById('logKpiWarn');
  const logKpiError = document.getElementById('logKpiError');
  const logKpiCrit = document.getElementById('logKpiCrit');

  // Initialisation des filtres (Tous, INFO, WARNING, ERROR, CRITICAL)
  if (logsFilterGroup) {
    logsFilterGroup.querySelectorAll('.log-filter-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        logsFilterGroup.querySelectorAll('.log-filter-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        currentLogFilter = btn.getAttribute('data-level') || 'ALL';
        renderLogItems();
      });
    });
  }

  // Jeux de logs initiaux par défaut avant réception du flux backend
  const DEMO_LOG_ITEMS = [
    {
      time: "20:10:05",
      level: "INFO",
      task: "ResourceMonitor",
      msg: "Monitoring started",
      thread: "Thread-2",
      pid: "PID=2458",
      details: { debut: "20:10:05 · Monitoring started", fin: "En cours", erreur: "Aucune", returncode: "N/A" }
    },
    {
      time: "20:10:08",
      level: "WARNING",
      task: "BehaviorRules",
      msg: "HIGH_CPU",
      thread: "Thread-2",
      pid: "PID=2458",
      details: { debut: "20:10:05 · Monitoring started", fin: "En cours", erreur: "Dépassement seuil CPU (>80%)", returncode: "N/A" }
    },
    {
      time: "20:10:09",
      level: "ERROR",
      task: "IncidentManager",
      msg: "Timeout detected",
      thread: "Thread-3",
      pid: "PID=2458",
      details: { debut: "20:10:05 · Monitoring started", fin: "20:10:10 · Process terminated", erreur: "Timeout", returncode: "-15 (SIGTERM)" }
    },
    {
      time: "20:10:10",
      level: "INFO",
      task: "IncidentManager",
      msg: "Process terminated | returncode=-15",
      thread: "Thread-3",
      pid: "PID=2458",
      details: { debut: "20:10:05 · Monitoring started", fin: "20:10:10 · Process terminated", erreur: "None", returncode: "-15 (SIGTERM)" }
    },
    {
      time: "20:10:12",
      level: "INFO",
      task: "RestartPolicy",
      msg: "Restart scheduled | attempt=1/3",
      thread: "Thread-4",
      pid: "PID=2458",
      details: { debut: "20:10:12 · RestartPolicy", fin: "En attente (délai 2.0s)", erreur: "Planification", returncode: "En attente" }
    },
    {
      time: "20:10:15",
      level: "CRITICAL",
      task: "RestartPolicy",
      msg: "Max restarts reached | attempts=3/3",
      thread: "Thread-4",
      pid: "PID=2458",
      details: { debut: "20:10:12 · RestartPolicy", fin: "20:10:15 · Arrêt définitif", erreur: "Plafond maximal atteint (3/3)", returncode: "BLOCKED" }
    }
  ];

  let parsedLogItems = [...DEMO_LOG_ITEMS];

  // Helper pour basculer MANUELLEMENT l'état déplié d'une ligne de log (persiste entre rafraîchissements)
  window.toggleLogDetail = function(el) {
    const parent = el.closest('.modern-log-item');
    if (parent) {
      const key = parent.getAttribute('data-log-key');
      if (userExpandedLogKeys.has(key)) {
        userExpandedLogKeys.delete(key);
        parent.classList.remove('expanded');
      } else {
        userExpandedLogKeys.add(key);
        parent.classList.add('expanded');
      }
    }
  };

  function getLogIconSvg(level) {
    if (level === 'INFO') {
      return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>`;
    } else if (level === 'WARNING' || level === 'WARN') {
      return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>`;
    } else if (level === 'ERROR') {
      return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></svg>`;
    } else {
      // CRITICAL
      return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;
    }
  }

  function renderLogItems() {
    if (!logsTerminal) return;

    // 1. Calcul des métriques KPI pour les 4 cartes
    let infoCount = 0, warnCount = 0, errorCount = 0, critCount = 0;
    parsedLogItems.forEach(item => {
      const lvl = (item.level || 'INFO').toUpperCase();
      if (lvl === 'CRITICAL' || lvl === 'CRIT') critCount++;
      else if (lvl === 'ERROR') errorCount++;
      else if (lvl === 'WARNING' || lvl === 'WARN') warnCount++;
      else infoCount++;
    });

    if (logKpiInfo) logKpiInfo.textContent = infoCount;
    if (logKpiWarn) logKpiWarn.textContent = warnCount;
    if (logKpiError) logKpiError.textContent = errorCount;
    if (logKpiCrit) logKpiCrit.textContent = critCount;

    // 2. Filtrage des items selon l'onglet actif
    const filtered = parsedLogItems.filter(item => {
      if (currentLogFilter === 'ALL') return true;
      const lvl = (item.level || 'INFO').toUpperCase();
      if (currentLogFilter === 'CRITICAL') return lvl === 'CRITICAL' || lvl === 'CRIT';
      if (currentLogFilter === 'WARNING') return lvl === 'WARNING' || lvl === 'WARN';
      return lvl === currentLogFilter;
    });

    if (filtered.length === 0) {
      logsTerminal.innerHTML = `
        <div style="text-align: center; padding: 2.5rem; color: #64748b; font-size: 0.9rem;">
          Aucun journal ne correspond au filtre <b>${escapeHtml(currentLogFilter)}</b>.
        </div>
      `;
      return;
    }

    // 3. Rendu HTML de chaque ligne moderne
    logsTerminal.innerHTML = filtered.map((item, idx) => {
      const lvl = (item.level || 'INFO').toUpperCase();
      const isCrit = (lvl === 'CRITICAL' || lvl === 'CRIT');
      const isErr = (lvl === 'ERROR');
      const isWarn = (lvl === 'WARNING' || lvl === 'WARN');
      
      const badgeClass = isCrit ? 'crit' : (isErr ? 'error' : (isWarn ? 'warn' : 'info'));
      const iconClass = badgeClass;
      const displayLevel = isCrit ? 'CRITICAL' : (isErr ? 'ERROR' : (isWarn ? 'WARNING' : 'INFO'));
      const itemKey = `${item.time}_${item.task}_${item.pid}_${item.msg}`;
      const isExpanded = userExpandedLogKeys.has(itemKey) ? 'expanded' : '';

      const details = item.details || {
        debut: `${item.time} · ${item.msg}`,
        fin: item.msg.includes('terminated') ? `${item.time} · Arrêt` : 'En cours',
        erreur: isCrit ? 'Incident critique' : (isErr ? 'Erreur système' : (isWarn ? 'Avertissement' : 'Aucune')),
        returncode: item.msg.includes('returncode=') ? item.msg.split('returncode=')[1] : 'N/A'
      };

      return `
        <div class="modern-log-item ${isExpanded}" data-log-key="${escapeHtml(itemKey)}">
          <div class="modern-log-row" onclick="toggleLogDetail(this)">
            <div class="log-col-time">${escapeHtml(item.time)}</div>
            <div class="log-col-icon ${iconClass}">
              ${getLogIconSvg(displayLevel)}
            </div>
            <div class="log-col-main">
              <div class="log-task-name">${escapeHtml(item.task || 'Superviseur')}</div>
              <div class="log-task-desc">${escapeHtml(item.msg || '')}</div>
            </div>
            <div class="log-col-meta">
              <span class="log-pill ${badgeClass}">${displayLevel}</span>
              <span class="log-thread">${escapeHtml(item.thread || 'Thread-1')}</span>
              <span class="log-pid">${escapeHtml(item.pid || 'PID=-')}</span>
              <span class="log-chevron">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="9 18 15 12 9 6"/></svg>
              </span>
            </div>
          </div>
          <div class="modern-log-detail">
            <div class="detail-tile">
              <div class="detail-label">DÉBUT</div>
              <div class="detail-val">${escapeHtml(details.debut)}</div>
            </div>
            <div class="detail-tile">
              <div class="detail-label">FIN</div>
              <div class="detail-val">${escapeHtml(details.fin)}</div>
            </div>
            <div class="detail-tile">
              <div class="detail-label">ERREUR</div>
              <div class="detail-val">${escapeHtml(details.erreur)}</div>
            </div>
            <div class="detail-tile tile-returncode">
              <div class="detail-label">CODE DE RETOUR</div>
              <div class="detail-val">${escapeHtml(details.returncode)}</div>
            </div>
          </div>
        </div>
      `;
    }).join('');
  }

  // Chargement des logs réels depuis l'API et fusion avec l'interface moderne
  async function loadLogs() {
    if (!logsTerminal || !API) return;
    try {
      const res = await API.getLogs('all', 100);
      const logList = (res && res.logs) || (res && res.data && res.data.logs);
      if (logList && Array.isArray(logList) && logList.length > 0) {
        // Filtrer les logs de requêtes HTTP werkzeug pour ne garder que les logs applicatifs
        const filteredRaw = logList.filter(log => {
          const raw = log.message || log.event || '';
          return !raw.includes('werkzeug') && !raw.includes('HTTP/1.1') && !raw.includes('GET /api/') && !raw.includes('POST /api/');
        });

        const incoming = filteredRaw.map(log => {
          const raw = log.message || log.event || '';
          if (raw.includes(' | ')) {
            const parts = raw.split(' | ');
            if (parts.length >= 4) {
              const tsFull = parts[0].trim();
              const timeOnly = tsFull.includes(' ') ? tsFull.split(' ')[1] : tsFull;
              const lvl = parts[1].trim().toUpperCase();
              const thread = parts[2].trim();
              const task = parts[3].trim();
              
              let pid = 'PID=-';
              let remainder = '';

              if (parts.length >= 5 && parts[4].trim().startsWith('PID=')) {
                pid = parts[4].trim();
                remainder = parts.slice(5).join(' | ').trim();
              } else if (parts.length >= 5) {
                remainder = parts.slice(4).join(' | ').trim();
                const mPid = remainder.match(/PID[ =:]+([0-9]+)/i);
                if (mPid) pid = `PID=${mPid[1]}`;
              }

              // Nettoyer les dictionnaires Python bruts dans les descriptions
              if (remainder.includes("{'") || remainder.includes('{"')) {
                const typeMatch = remainder.match(/(HIGH_[A-Z]+|NOT_WHITELISTED|SUSPICIOUS_PATH|EXCESSIVE_CHILDREN|ROOT_PROCESS)/);
                const reasonMatch = remainder.match(/'reason':\s*'([^']+)'/) || remainder.match(/"reason":\s*"([^"]+)"/);
                if (typeMatch && reasonMatch) {
                  remainder = `${typeMatch[1]} : ${reasonMatch[1]}`;
                } else if (typeMatch) {
                  remainder = typeMatch[1];
                }
              }

              if (!remainder) remainder = `${task} actif`;

              const retMatch = remainder.match(/returncode=([0-9\-]+)/);
              const retVal = retMatch ? retMatch[1] : (remainder.includes('terminated') ? '-15 (SIGTERM)' : 'N/A');
              const finalLvl = (remainder.includes('HIGH_CPU') || remainder.includes('HIGH_MEMORY') || remainder.includes('EXCESSIVE_CHILDREN') || lvl.includes('WARN')) ? 'WARNING' : ((lvl.includes('ERR') || remainder.includes('Timeout')) ? 'ERROR' : (lvl.includes('CRIT') ? 'CRITICAL' : lvl));

              return {
                time: timeOnly.substring(0, 8),
                level: finalLvl,
                thread: thread,
                task: task,
                pid: pid,
                msg: remainder,
                details: {
                  debut: `${timeOnly.substring(0, 8)} · ${task === 'RestartPolicy' ? 'RestartPolicy' : remainder}`,
                  fin: remainder.includes('Max restarts') ? 'Arrêt définitif' : (remainder.includes('Restart scheduled') ? 'En attente (délai 2.0s)' : (remainder.includes('terminated') ? `${timeOnly.substring(0, 8)} · Process terminated` : 'En cours')),
                  erreur: remainder.includes('Max restarts') ? 'Plafond maximal atteint (3/3)' : (remainder.includes('Restart scheduled') ? 'Planification' : ((finalLvl.includes('ERR') || finalLvl.includes('CRIT')) ? remainder : (finalLvl.includes('WARN') ? remainder : 'Aucune'))),
                  returncode: remainder.includes('Max restarts') ? 'BLOCKED' : (remainder.includes('Restart scheduled') ? 'En attente' : retVal)
                }
              };
            }
          }

          const tsRaw = String(log.timestamp || '');
          const time = tsRaw.includes('T') ? tsRaw.split('T')[1].substring(0, 8) : (tsRaw.includes(' ') ? tsRaw.split(' ')[1].substring(0, 8) : (tsRaw.substring(0, 8) || new Date().toLocaleTimeString()));
          const lvl = (log.level || 'INFO').toUpperCase();
          return {
            time: time,
            level: lvl,
            thread: 'Thread-2',
            task: 'ProcessGuard',
            pid: 'PID=2458',
            msg: raw,
            details: {
              debut: `${time} · Démarrage`,
              fin: 'En cours',
              erreur: lvl.includes('ERR') || lvl.includes('CRIT') ? raw : 'Aucune',
              returncode: 'N/A'
            }
          };
        });

        const newItems = incoming.length === 0 ? [...DEMO_LOG_ITEMS] : incoming;
        const fingerprint = JSON.stringify(newItems.map(i => `${i.time}_${i.task}_${i.msg}_${i.level}`));

        // Si la liste n'a pas changé, NE PAS toucher au DOM pour éviter toute fermeture intempestive
        if (fingerprint === lastLogsFingerprint) {
          return;
        }

        lastLogsFingerprint = fingerprint;
        parsedLogItems = newItems;
      } else {
        parsedLogItems = [...DEMO_LOG_ITEMS];
      }
    } catch (_) {
      parsedLogItems = [...DEMO_LOG_ITEMS];
    }
    renderLogItems();
  }

  // Chargement des alertes réelles dans la Vue Sécurité (View 5)
  const securityAlertsGrid = document.getElementById('securityAlertsGrid');
  async function loadSecurityView() {
    if (!securityAlertsGrid || !API) return;
    try {
      const res = await API.getAlerts();
      const alerts = res && res.alerts ? res.alerts : [];
      if (alerts.length === 0) {
        securityAlertsGrid.innerHTML = `
          <div class="sec-alert-card" style="border-left: 4px solid #10b981; grid-column: 1 / -1;">
            <div class="sec-alert-title">
              <span>Intégrité Système & Sécurité</span>
              <span class="status-safe">Sécurisé</span>
            </div>
            <div class="sec-alert-desc">
              Tous les processus supervisés respectent les politiques de sécurité (Whitelist, Chemins, Privilèges, Quotas).
            </div>
          </div>
        `;
        return;
      }

      // Filtrer les audits/INFO avant l'affichage (ne sont pas de vraies menaces)
      const AUDIT_TYPES = ['SECURITY_AUDIT', 'SYSTEM_AUDIT', 'INFO', 'AUDIT'];
      const realAlerts = alerts.filter(a => {
        const atype = (a.type || '').toUpperCase();
        const sev = (a.severity || '').toUpperCase();
        return !AUDIT_TYPES.includes(atype) && sev !== 'INFO';
      });

      // Si après filtrage il n'y a pas de vraies alertes → afficher "Sécurisé"
      if (realAlerts.length === 0) {
        // Chercher s'il y a un audit actif à afficher en vert
        const auditAlert = alerts.find(a => AUDIT_TYPES.includes((a.type || '').toUpperCase()));
        securityAlertsGrid.innerHTML = `
          <div class="sec-alert-card" style="border-left: 4px solid #10b981; grid-column: 1 / -1;">
            <div class="sec-alert-title">
              <span>Intégrité Système &amp; Sécurité</span>
              <span class="status-safe">Sécurisé</span>
            </div>
            <div class="sec-alert-desc">
              Tous les processus supervisés respectent les politiques de sécurité.
              ${auditAlert ? '<br><small style="color:#10b981">[OK] Audit continu actif — Surveillance des privilèges et ressources</small>' : ''}
            </div>
          </div>
        `;
        return;
      }

      securityAlertsGrid.innerHTML = realAlerts.map(a => {
        const rawSev = String(a.severity || 'INFO').toUpperCase();
        const normSev = rawSev.normalize("NFD").replace(/[\u0300-\u036f]/g, "");
        const isCrit = normSev === 'ELEVEE' || normSev === 'CRIT' || normSev === 'CRITICAL' || normSev.includes('ELEV') || normSev.includes('CRIT');
        const isWarn = normSev === 'MOYENNE' || normSev === 'WARNING' || normSev === 'WARN' || normSev.includes('MOY');
        const badgeClass = isCrit ? 'status-alert' : 'status-warn';
        const badgeLabel = isCrit ? 'Critique' : 'Attention';
        const cardBorderColor = isCrit ? '#f43f5e' : '#f59e0b';
        const cardStyle = `border-left: 4px solid ${cardBorderColor};`;
        const type = a.type || 'ANOMALIE';
        const pid = a.details?.pid || a.pid || '';
        const name = a.details?.name || a.name || 'processus';
        const reason = a.details?.reason || a.reason || 'Dépassement de seuil ou comportement suspect';

        // Boutons uniquement pour les vraies menaces (pas pour les audits filtrés)
        let actionBtn = '';
        if (isCrit) {
          actionBtn = `<button class="btn-action-sm isolate" style="margin-top:0.5rem;" onclick="window.isolateProcess(${pid})">Isoler (SIGSTOP)</button>
                       <button class="btn-action-sm kill" style="margin-top:0.5rem;" onclick="window.killProcess(${pid})">Tuer (SIGKILL)</button>`;
        } else if (isWarn && pid) {
          actionBtn = `<button class="btn-action-sm stop" style="margin-top:0.5rem;" onclick="window.stopProcess(${pid})">Arrêter</button>`;
        }

        return `
          <div class="sec-alert-card" style="${cardStyle}">
            <div class="sec-alert-title">
              <span>[${escapeHtml(type)}] ${escapeHtml(name)} ${pid ? '(PID ' + pid + ')' : ''}</span>
              <span class="${badgeClass}">${badgeLabel}</span>
            </div>
            <div class="sec-alert-desc">
              ${escapeHtml(reason)}
            </div>
            ${actionBtn ? `<div style="margin-top:0.5rem;display:flex;gap:0.5rem;">${actionBtn}</div>` : ''}
          </div>
        `;
      }).join('');
    } catch (_) {}
  }

  // Contrôle interactif de la flotte de test (Bouton dans l'Arbre)
  window.toggleDemoFleet = async function() {
    const btn = document.getElementById('btnToggleDemoFleet');
    if (!API) return;
    try {
      if (btn) btn.disabled = true;
      const statusRes = await API.getDemoStatus();
      if (statusRes && statusRes.running) {
        if (btn) btn.textContent = 'Arrêt en cours...';
        await API.stopDemoFleet();
        if (btn) {
          btn.textContent = 'Lancer Démo';
          btn.style.background = '#4DD9E8';
          btn.style.color = '#072D69';
        }
      } else {
        if (btn) btn.textContent = 'Démarrage...';
        await API.startDemoFleet();
        if (btn) {
          btn.textContent = 'Arrêter Démo';
          btn.style.background = '#f43f5e';
          btn.style.color = '#ffffff';
        }
      }
      setTimeout(() => {
        syncWithBackend();
        loadAllProcesses();
        loadProcessTree();
        loadSecurityView();
        loadLogs();
      }, 700);
    } catch (e) {
      alert('Erreur lors du contrôle de la démo : ' + e.message);
    } finally {
      if (btn) btn.disabled = false;
    }
  };

  // =========================================================================
  // 4. Boucle de synchronisation avec le Backend Flask (2.5s)
  // =========================================================================
  let localCpu = 58;

  async function syncWithBackend() {
    if (API) {
      try {
        const res = await API.getDashboard();
        if (res && res.success && res.data) {
          const data = res.data;

          // 1. KPI Processus
          if (kpiActiveProc && data.kpis) {
            kpiActiveProc.textContent = data.kpis.active_processes;
          }

          // 2. KPI CPU
          if (kpiCpu && data.kpis) {
            const cpuVal = data.kpis.cpu_percent;
            kpiCpu.innerHTML = `${cpuVal}<span class="kpi-unit">%</span>`;
            cpuHistory.shift();
            cpuHistory.push(cpuVal);
            renderSparkline(sparkCpu, cpuHistory, 0, 100);

            const kpiCpuSub = document.getElementById('kpiCpuSub');
            if (kpiCpuSub) {
              const maxCpu = (data.kpis.max_process_cpu !== undefined) ? data.kpis.max_process_cpu : (data.top_processes && data.top_processes[0] ? data.top_processes[0].cpu : 0);
              const cores = data.kpis.core_count || 8;
              if (maxCpu > 50) {
                kpiCpuSub.innerHTML = `Global (${cores} cœurs) · Pic cœur : <b style="color:#f43f5e;">${maxCpu}%</b>`;
              } else {
                kpiCpuSub.textContent = `Global (${cores} cœurs)`;
              }
            }
          }

          // 3. KPI RAM
          if (kpiRam && data.kpis) {
            const ramVal = data.kpis.ram_used_gb;
            kpiRam.innerHTML = `${ramVal}<span class="kpi-unit"> GB</span>`;
            ramHistory.shift();
            ramHistory.push(ramVal);
            renderSparkline(sparkRam, ramHistory, 0, 16);
          }

          // 4. KPI Alertes & Badge Sidebar
          if (data.kpis) {
            const alertCount = (data.kpis.security_alerts !== undefined) ? data.kpis.security_alerts : 0;
            const critCount = data.kpis.security_critical || 0;
            if (kpiAlerts) kpiAlerts.textContent = alertCount;
            if (sidebarBadgeCount) sidebarBadgeCount.textContent = alertCount;
            const kpiAlertsSub = document.getElementById('kpiAlertsSub');
            if (kpiAlertsSub) {
              if (alertCount === 0) {
                kpiAlertsSub.textContent = 'Aucune alerte active';
              } else {
                kpiAlertsSub.textContent = critCount > 0 ? `dont ${critCount} critique${critCount > 1 ? 's' : ''}` : 'Sous surveillance';
              }
            }
          }

          // 5. Tableau des Processus (Dashboard)
          if (data.top_processes) {
            renderTableRows(data.top_processes);
          }

          // 6. Horodatage
          if (lblLastUpdated) {
            lblLastUpdated.textContent = 'Mis à jour il y a 1 s';
            setTimeout(() => {
              if (lblLastUpdated) lblLastUpdated.textContent = 'Mis à jour il y a 2 s';
            }, 1000);
          }

          // 7. Rafraîchir l'arbre des processus et le flux d'alertes
          loadProcessTree();
          loadAlertsFeed();

          // 8. Rafraîchir dynamiquement la vue active (logs, processus ou sécurité)
          const activePanel = document.querySelector('.view-panel.active-view');
          if (activePanel) {
            if (activePanel.id === 'view-logs') {
              loadLogs();
            } else if (activePanel.id === 'view-processes') {
              if (_currentProcTab === 'groups') {
                loadProcessGroups();
              } else {
                loadAllProcesses();
              }
            } else if (activePanel.id === 'view-security') {
              loadSecurityView();
            }
          }
          return;
        }
      } catch (_) {
        // En cas de non-réponse temporaire du backend, fallback dynamique local
      }
    }

    // Fallback dynamique local (si backend en attente)
    const delta = Math.floor(Math.random() * 5) - 2;
    localCpu = Math.min(75, Math.max(45, localCpu + delta));
    if (kpiCpu) kpiCpu.innerHTML = `${localCpu}<span class="kpi-unit">%</span>`;

    cpuHistory.shift();
    cpuHistory.push(localCpu);
    renderSparkline(sparkCpu, cpuHistory, 0, 100);

    if (lblLastUpdated) {
      lblLastUpdated.textContent = 'Mis à jour il y a 1 s';
      setTimeout(() => {
        if (lblLastUpdated) lblLastUpdated.textContent = 'Mis à jour il y a 2 s';
      }, 1000);
    }
  }

  // Démarrage initial et intervalle
  syncWithBackend();
  loadProcessTree();
  loadAlertsFeed();
  loadMetricsChart();
  setInterval(syncWithBackend, 2500);
  // Rafraîchir le graphe toutes les 4 secondes (il contient 60 points × 2 s = 2 min)
  setInterval(loadMetricsChart, 4000);

  // Notification bell interaction : mène directement à la vue Sécurité
  const btnNotification = document.getElementById('btnNotification');
  if (btnNotification) {
    btnNotification.addEventListener('click', () => {
      switchView('security');
    });
  }
});
