'use strict';

const { contextBridge, ipcRenderer } = require('electron');

// Only a narrow, explicit set of functions is exposed to the renderer.
// The renderer never gets ipcRenderer, require(), or any Node primitive.
contextBridge.exposeInMainWorld('nova', {
  vault: {
    exists: () => ipcRenderer.invoke('vault:exists'),
    create: (masterPassword) => ipcRenderer.invoke('vault:create', masterPassword),
    unlock: (masterPassword) => ipcRenderer.invoke('vault:unlock', masterPassword),
    unlockWithRecovery: (recoveryCode) => ipcRenderer.invoke('vault:unlockWithRecovery', recoveryCode),
    lock: () => ipcRenderer.invoke('vault:lock'),
    isUnlocked: () => ipcRenderer.invoke('vault:isUnlocked'),
    changeMasterPassword: (currentPassword, newPassword) =>
      ipcRenderer.invoke('vault:changeMasterPassword', { currentPassword, newPassword }),
    setMasterPasswordAfterRecovery: (newPassword) =>
      ipcRenderer.invoke('vault:setMasterPasswordAfterRecovery', newPassword),
    regenerateRecoveryCode: () => ipcRenderer.invoke('vault:regenerateRecoveryCode'),
    onLocked: (callback) => {
      const handler = (_evt, payload) => callback(payload);
      ipcRenderer.on('vault:locked', handler);
      return () => ipcRenderer.removeListener('vault:locked', handler);
    },
  },
  entries: {
    list: () => ipcRenderer.invoke('entries:list'),
    get: (id) => ipcRenderer.invoke('entries:get', id),
    getSecret: (id) => ipcRenderer.invoke('entries:getSecret', id),
    add: (entry) => ipcRenderer.invoke('entries:add', entry),
    update: (id, patch) => ipcRenderer.invoke('entries:update', id, patch),
    delete: (id) => ipcRenderer.invoke('entries:delete', id),
  },
  clipboard: {
    copy: (text) => ipcRenderer.invoke('clipboard:copy', text),
  },
  settings: {
    get: () => ipcRenderer.invoke('settings:get'),
    set: (patch) => ipcRenderer.invoke('settings:set', patch),
  },
  vaultSettings: {
    get: () => ipcRenderer.invoke('vaultSettings:get'),
    set: (patch) => ipcRenderer.invoke('vaultSettings:set', patch),
  },
  generator: {
    generate: (options) => ipcRenderer.invoke('generator:generate', options),
  },
  strength: {
    // Computed in the main process (zxcvbn is a third-party module and can't be
    // required inside a sandboxed preload script). The password is sent only over
    // the local IPC channel — it never leaves the device.
    check: (password, userInputs = []) => ipcRenderer.invoke('strength:check', password, userInputs),
  },
});
