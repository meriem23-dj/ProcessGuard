const { app, BrowserWindow } = require('electron');
const path = require('path');
const { spawn } = require('child_process');
const http = require('http');

let pythonProcess = null;

function checkBackendRunning(callback) {
  const req = http.get('http://127.0.0.1:5000/api/health', (res) => {
    callback(res.statusCode === 200);
  });
  req.on('error', () => callback(false));
  req.setTimeout(800, () => {
    req.destroy();
    callback(false);
  });
}

function startBackend() {
  checkBackendRunning((isRunning) => {
    if (isRunning) {
      console.log('[ProcessGuard] Backend Flask déjà actif sur le port 5000.');
      return;
    }

    const projectRoot = path.join(__dirname, '../..');
    const pythonCmd = process.platform === 'win32' ? 'python' : 'python3';

    try {
      pythonProcess = spawn(pythonCmd, ['-m', 'backend.app'], {
        cwd: projectRoot,
        env: { ...process.env, PYTHONUNBUFFERED: '1' },
        stdio: 'ignore'
      });

      pythonProcess.on('error', (err) => {
        console.warn('[ProcessGuard] Impossible de démarrer le backend Python automatiquement :', err.message);
      });

      console.log('[ProcessGuard] Backend Flask lancé en tâche de fond (PID ' + pythonProcess.pid + ').');
    } catch (e) {
      console.warn('[ProcessGuard] Exception démarrage backend :', e);
    }
  });
}

function createWindow() {
  const mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 1024,
    minHeight: 700,
    backgroundColor: '#DBF2FC',
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      nodeIntegration: false,
      contextIsolation: true
    }
  });

  mainWindow.loadFile(path.join(__dirname, '../src/index.html'));

  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
  });
}

app.whenReady().then(() => {
  startBackend();
  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('will-quit', () => {
  if (pythonProcess && !pythonProcess.killed) {
    try {
      pythonProcess.kill();
    } catch (_) {}
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
