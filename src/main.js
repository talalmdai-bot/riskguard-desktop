// v383 — RiskGuard desktop shell: a window around the live site, so every
// site deploy reaches desktop users without reinstalling.
const { app, BrowserWindow, Menu, dialog, screen, shell, session } = require('electron');
const { autoUpdater } = require('electron-updater');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const APP_ORIGIN = 'https://riskguard.wiseacademy.co.il';
const START_URL = `${APP_ORIGIN}/dashboard`;
const PROTOCOL = 'riskguard';
const LOGIN_WAIT_MS = 10 * 60 * 1000;
const UPDATE_CHECK_MS = 6 * 60 * 60 * 1000;
const ALLOWED_PERMISSIONS = new Set(['notifications', 'clipboard-sanitized-write', 'fullscreen']);

const stateFile = () => path.join(app.getPath('userData'), 'window-state.json');

function readWindowState() {
  let state;
  try {
    state = JSON.parse(fs.readFileSync(stateFile(), 'utf8'));
  } catch {
    return { width: 1400, height: 900 };
  }
  return keepOnScreen(state);
}

// v401 — a position saved on a monitor that is no longer connected opened the
// window off screen, so the app looked like it never started. Keep the saved
// spot only when part of the title bar is on a connected screen; otherwise
// Electron centres the window on the main screen.
function keepOnScreen(state) {
  const { workArea } = screen.getPrimaryDisplay();
  const width = Math.min(state.width || 1400, workArea.width);
  const height = Math.min(state.height || 900, workArea.height);
  const { x, y } = state;
  const titleBarVisible =
    Number.isFinite(x) &&
    Number.isFinite(y) &&
    screen.getAllDisplays().some(({ workArea: a }) => {
      const overlapX = Math.min(x + width, a.x + a.width) - Math.max(x, a.x);
      return overlapX >= 100 && y >= a.y && y + 30 <= a.y + a.height;
    });
  return titleBarVisible
    ? { ...state, width, height }
    : { width, height, maximized: state.maximized };
}

function saveWindowState(win) {
  const state = { ...win.getNormalBounds(), maximized: win.isMaximized() };
  try {
    fs.writeFileSync(stateFile(), JSON.stringify(state));
  } catch {
    // Not worth failing the close over.
  }
}

const isAppUrl = (url) => {
  try {
    return new URL(url).origin === APP_ORIGIN;
  } catch {
    return false;
  }
};

const isGoogleSignIn = (url) => {
  try {
    return new URL(url).origin === 'https://accounts.google.com';
  } catch {
    return false;
  }
};

// Google refuses sign-in inside an app window, so its button opens the system
// browser on /desktop-login with a PKCE challenge; the browser sends back
// riskguard://login?code=..., and only this verifier turns that code into a session.
let pendingLogin = null;

function startBrowserLogin() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  pendingLogin = { verifier, expiresAt: Date.now() + LOGIN_WAIT_MS };
  shell.openExternal(`${APP_ORIGIN}/desktop-login?challenge=${challenge}`);
}

function finishBrowserLogin(win, url) {
  let code;
  try {
    const u = new URL(url);
    if (u.protocol !== `${PROTOCOL}:` || u.hostname !== 'login') return;
    code = u.searchParams.get('code');
  } catch {
    return;
  }
  // Only a sign-in this app started, so a stray link can't sign it in to another account.
  if (!pendingLogin || pendingLogin.expiresAt < Date.now() || !/^[a-f0-9]{64}$/.test(code || '')) return;
  const { verifier } = pendingLogin;
  pendingLogin = null;
  win.loadURL(`${APP_ORIGIN}/desktop-login/finish#code=${code}&verifier=${verifier}`);
}

// v383a — the app updates itself from latest.yml next to the installer
// (package.json build.publish). A downloaded update installs when the app
// closes; the user may restart now, never forced (a trading session may be open).
function startAutoUpdates(getWindow) {
  // v422 — the Mac build is not signed by Apple, and macOS installs updates only
  // into a signed app, so Mac users download a new version from the site.
  if (!app.isPackaged || process.platform === 'darwin') return;
  autoUpdater.autoInstallOnAppQuit = true;
  let asked = false;
  autoUpdater.on('update-downloaded', async (info) => {
    if (asked) return;
    asked = true;
    const { response } = await dialog.showMessageBox(getWindow(), {
      type: 'info',
      title: 'RiskGuard',
      message: `גרסה חדשה של RiskGuard מוכנה (${info.version})`,
      detail: 'היא תותקן לבד בסגירה הבאה של התוכנה',
      buttons: ['הפעל מחדש עכשיו', 'אחר כך'],
      defaultId: 1,
      cancelId: 1,
    });
    if (response === 0) autoUpdater.quitAndInstall(true, true);
  });
  // Offline or the file host down: try again at the next check.
  autoUpdater.on('error', (err) => console.error('[update]', err && err.message));
  const check = () => autoUpdater.checkForUpdates().catch(() => {});
  check();
  setInterval(check, UPDATE_CHECK_MS);
}

const protocolUrl = (argv) => argv.find((a) => a.startsWith(`${PROTOCOL}://`));

const offlinePage = `data:text/html;charset=utf-8,${encodeURIComponent(`<!doctype html>
<html lang="he" dir="rtl"><body style="margin:0;height:100vh;display:grid;place-items:center;
background:#101115;color:#e8e8ea;font-family:Segoe UI,Arial,sans-serif;text-align:center">
<div><h2 style="font-weight:600">אין חיבור ל-RiskGuard</h2>
<p style="color:#9a9aa2">בדוק את החיבור לאינטרנט ונסה שוב</p>
<button onclick="location.href='${START_URL}'" style="margin-top:12px;padding:10px 22px;
border:0;border-radius:10px;background:#e8e8ea;color:#101115;font-size:15px;cursor:pointer">נסה שוב</button>
</div></body></html>`)}`;

function createWindow() {
  const state = readWindowState();
  const win = new BrowserWindow({
    x: state.x,
    y: state.y,
    width: state.width,
    height: state.height,
    minWidth: 380,
    minHeight: 600,
    backgroundColor: '#101115',
    title: 'RiskGuard',
    icon: path.join(__dirname, 'icon.png'),
    webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  if (state.maximized) win.maximize();

  // Links that open a new window and leave the app (guides, broker sites) go to the
  // system browser. The Tradovate connect popup stays inside: it starts on our
  // origin and needs this session's OAuth cookie. Google sign-in goes through the browser.
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (isGoogleSignIn(url)) {
      startBrowserLogin();
      return { action: 'deny' };
    }
    if (isAppUrl(url)) return { action: 'allow' };
    if (/^https?:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });

  win.webContents.on('did-fail-load', (_e, code, _desc, url, isMainFrame) => {
    // -3 = aborted (a newer navigation replaced this one).
    if (isMainFrame && code !== -3 && isAppUrl(url)) win.loadURL(offlinePage);
  });

  // No menu bar, so restore the usual reload and zoom keys.
  win.webContents.on('before-input-event', (event, input) => {
    if (input.type !== 'keyDown') return;
    const ctrl = input.control || input.meta;
    if (input.key === 'F5' || (ctrl && input.key.toLowerCase() === 'r')) {
      win.webContents.reload();
      event.preventDefault();
    } else if (ctrl && (input.key === '=' || input.key === '+')) {
      win.webContents.setZoomLevel(win.webContents.getZoomLevel() + 0.5);
      event.preventDefault();
    } else if (ctrl && input.key === '-') {
      win.webContents.setZoomLevel(win.webContents.getZoomLevel() - 0.5);
      event.preventDefault();
    } else if (ctrl && input.key === '0') {
      win.webContents.setZoomLevel(0);
      event.preventDefault();
    }
  });

  win.on('close', () => saveWindowState(win));
  win.loadURL(START_URL);
  return win;
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  let mainWindow = null;

  app.on('second-instance', (_e, argv) => {
    if (!mainWindow) return;
    const url = protocolUrl(argv);
    if (url) finishBrowserLogin(mainWindow, url);
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  });

  // v422 — macOS hands riskguard:// links to this event, not to argv.
  let pendingProtocolUrl = null;
  app.on('open-url', (event, url) => {
    event.preventDefault();
    if (!mainWindow) {
      pendingProtocolUrl = url;
      return;
    }
    finishBrowserLogin(mainWindow, url);
    mainWindow.focus();
  });

  app.whenReady().then(() => {
    app.setAppUserModelId('il.co.wiseacademy.riskguard');
    app.setAsDefaultProtocolClient(PROTOCOL);
    // v422 — on a Mac copy, paste and quit (Cmd+C/V/Q) live in the menu bar,
    // so it keeps the standard app, edit and window menus (Cmd+W, Cmd+M); Windows stays menu-less.
    Menu.setApplicationMenu(
      process.platform === 'darwin' ? Menu.buildFromTemplate([{ role: 'appMenu' }, { role: 'editMenu' }, { role: 'windowMenu' }]) : null,
    );
    session.defaultSession.setPermissionRequestHandler((wc, permission, callback) => {
      callback(isAppUrl(wc.getURL()) && ALLOWED_PERMISSIONS.has(permission));
    });
    mainWindow = createWindow();
    if (pendingProtocolUrl) finishBrowserLogin(mainWindow, pendingProtocolUrl);
    startAutoUpdates(() => mainWindow);
  });

  app.on('window-all-closed', () => app.quit());
}
