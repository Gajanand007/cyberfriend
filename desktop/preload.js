/* the one thing the page may ask the window for: save a backup file in the Downloads folder */
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('cyberfriendDesktop', { saveBackup: (text) => ipcRenderer.invoke('save-backup', String(text)) });
