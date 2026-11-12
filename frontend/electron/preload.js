const { contextBridge } = require('electron');

contextBridge.exposeInMainWorld('processGuardAPI', {
  platform: process.platform,
  version: '0.1.0'
});

