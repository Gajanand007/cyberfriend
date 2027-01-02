/* The desktop window for Cyberfriend. The app's own files are served inside the window, and nothing else can load there. */
const { app, BrowserWindow, Menu, ipcMain, protocol, session, shell, nativeTheme } = require('electron');
const fs = require('fs'), path = require('path');

const ROOT = path.join(__dirname, 'app'), HOME = 'app://cyberfriend/index.html';
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.txt': 'text/plain; charset=utf-8', '.woff2': 'font/woff2' };
const CSP = "default-src 'none'; script-src 'self' blob: 'unsafe-eval'; worker-src blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src data: blob:; base-uri 'none'; form-action 'none'; frame-src 'none'";

protocol.registerSchemesAsPrivileged([{ scheme: 'app', privileges: { standard: true, secure: true } }]);
app.setAppUserModelId('com.cyberfriend.desktop');
/* no part of the window's engine may look up or contact any site, not even for its own updates or dictionaries */
app.commandLine.appendSwitch('host-resolver-rules', 'MAP * ~NOTFOUND');
app.commandLine.appendSwitch('no-proxy-server');
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-component-update');

const reply = async (req) => {
  const u = new URL(req.url), file = path.normalize(path.join(ROOT, decodeURIComponent(u.pathname)));
  if (u.host !== 'cyberfriend' || !file.startsWith(ROOT + path.sep)) return new Response('Not found', { status: 404 });
  try { return new Response(await fs.promises.readFile(file), { headers: { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff' } }); }
  catch (e) { return new Response('Not found', { status: 404 }); }
};

/* remembers the size and place of the window */
const stateFile = () => path.join(app.getPath('userData'), 'window.json');
const readState = () => { try { const s = JSON.parse(fs.readFileSync(stateFile(), 'utf8')); return s.width > 300 && s.height > 300 ? s : {}; } catch (e) { return {}; } };
const saveState = (win) => { try { fs.writeFileSync(stateFile(), JSON.stringify({ ...win.getNormalBounds(), full: win.isMaximized() })); } catch (e) { /* the default size is used next time */ } };

const outside = (url) => { if (/^https:\/\//i.test(url)) shell.openExternal(url); };
const move = (win, by) => { const n = win.webContents.navigationHistory; if (by < 0 ? n.canGoBack() : n.canGoForward()) n.goToOffset(by); };

let win = null;
function open() {
  const s = readState(), { screen } = require('electron');
  const seen = Number.isFinite(s.x) && screen.getAllDisplays().some(({ workArea: a }) => s.x < a.x + a.width - 80 && s.x + s.width > a.x + 80 && s.y >= a.y - 10 && s.y < a.y + a.height - 80);
  win = new BrowserWindow({
    width: s.width || 1280, height: s.height || 860, ...(seen ? { x: s.x, y: s.y } : {}), minWidth: 420, minHeight: 480, title: 'Cyberfriend', show: false, autoHideMenuBar: true,
    backgroundColor: nativeTheme.shouldUseDarkColors ? '#0b1411' : '#eaf0ed',
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, nodeIntegration: false, webviewTag: false, spellcheck: false }
  });
  const web = win.webContents;
  const show = () => { if (!win || win.isVisible()) return; if (s.full) win.maximize(); win.show(); };
  win.once('ready-to-show', show); setTimeout(show, 4000);
  win.on('close', () => saveState(win)); win.on('closed', () => { win = null; });
  win.on('app-command', (e, c) => { if (c === 'browser-backward') move(win, -1); if (c === 'browser-forward') move(win, 1); });
  web.setWindowOpenHandler(({ url }) => { outside(url); return { action: 'deny' }; });
  web.on('will-navigate', (e, url) => { if (!url.startsWith('app://cyberfriend/')) { e.preventDefault(); outside(url); } });
  web.on('context-menu', (e, p) => {
    const f = p.editFlags, items = p.isEditable ? [{ role: 'undo', enabled: f.canUndo }, { type: 'separator' }, { role: 'cut', enabled: f.canCut }, { role: 'copy', enabled: f.canCopy }, { role: 'paste', enabled: f.canPaste }, { type: 'separator' }, { role: 'selectAll' }] : p.selectionText ? [{ role: 'copy' }, { role: 'selectAll' }] : p.linkURL.startsWith('https:') ? [{ label: 'Open in your browser', click: () => outside(p.linkURL) }] : [];
    if (items.length) Menu.buildFromTemplate(items).popup({ window: win });
  });
  win.loadURL(HOME);
}

if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
  app.on('window-all-closed', () => app.quit());
  app.whenReady().then(() => {
    const ses = session.defaultSession;
    protocol.handle('app', reply);
    /* the window has no way to reach the internet or this computer's network */
    ses.webRequest.onBeforeRequest((d, done) => done({ cancel: !/^(app:\/\/cyberfriend\/|blob:|data:|devtools:)/.test(d.url) }));
    ses.setSpellCheckerEnabled(false);
    ses.setPermissionRequestHandler((w, p, done) => done(p === 'clipboard-sanitized-write'));
    ses.setPermissionCheckHandler((w, p) => p === 'clipboard-sanitized-write');
    /* the page itself can start no downloads. A backup goes to the Downloads folder, and the folder opens with the file selected */
    ses.on('will-download', (e) => e.preventDefault());
    ipcMain.handle('save-backup', async (e, text) => {
      if (!win || e.senderFrame !== win.webContents.mainFrame || typeof text !== 'string') return null;
      const dir = app.getPath('downloads');
      for (let n = 1; n < 1000; n++) {
        const file = path.join(dir, `cyberfriend-backup${n > 1 ? ` (${n})` : ''}.json`);
        try { await fs.promises.writeFile(file, text, { flag: 'wx' }); shell.showItemInFolder(file); return file; } catch (x) { if (x.code !== 'EEXIST') return null; }
      }
      return null;
    });
    Menu.setApplicationMenu(Menu.buildFromTemplate([
      { label: 'File', submenu: [{ role: 'quit', label: 'Exit' }] },
      { role: 'editMenu' },
      { label: 'View', submenu: [
        { label: 'Back', accelerator: 'Alt+Left', click: () => win && move(win, -1) }, { label: 'Forward', accelerator: 'Alt+Right', click: () => win && move(win, 1) }, { type: 'separator' },
        { role: 'zoomIn', accelerator: 'CmdOrCtrl+=' }, { role: 'zoomIn', accelerator: 'CmdOrCtrl+Plus', visible: false }, { role: 'zoomOut' }, { role: 'resetZoom', label: 'Normal size' }, { type: 'separator' }, { role: 'togglefullscreen' }] }
    ]));
    open();
  });
}
