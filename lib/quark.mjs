// Finding and driving a Chromium-family browser for Quark sign-in.
//
// Quark itself is preferred because Kbot's web app is tuned for it, but Quark
// on Windows is a process singleton: a second launch usually forwards the URL
// to the running instance. That is fine for login (the user sees a window),
// but it means the debug port only exists when Quark was started with one.
// Edge/Chrome are the fallback for a fully isolated profile.
import { spawn, execFileSync } from "node:child_process"
import { existsSync, mkdirSync, statSync, rmSync } from "node:fs"
import { createServer } from "node:net"
import path from "node:path"
import os from "node:os"
import { connect, waitForVersion, sleep } from "./cdp.mjs"
import { LOGIN_URL, profileBaseDir } from "./config.mjs"

export function freePort(start = 9333) {
  return new Promise((resolve, reject) => {
    const tryPort = (p) => {
      if (p > start + 300) return reject(new Error("没有可用的本地调试端口"))
      const s = createServer()
      s.once("error", () => tryPort(p + 1))
      s.once("listening", () => s.close(() => resolve(p)))
      s.listen(p, "127.0.0.1")
    }
    tryPort(start)
  })
}

function firstExisting(list) {
  for (const c of list) {
    try {
      if (c && existsSync(c) && statSync(c).isFile()) return c
    } catch { /* keep looking */ }
  }
  return null
}

function macAppCandidates(env, app, exe) {
  const home = env.HOME || os.homedir()
  return [
    path.join("/Applications", `${app}.app`, "Contents", "MacOS", exe),
    path.join(home, "Applications", `${app}.app`, "Contents", "MacOS", exe),
  ]
}

function quarkCandidates(env = process.env, platform = process.platform) {
  const out = []
  if (env.QUARK_PATH) out.push(env.QUARK_PATH)
  if (platform === "win32") {
    out.push(
      "D:\\Quark\\quark.exe",
      "C:\\Program Files\\Quark\\quark.exe",
      "C:\\Program Files (x86)\\Quark\\quark.exe",
      env.LOCALAPPDATA ? path.win32.join(env.LOCALAPPDATA, "Quark", "quark.exe") : "",
    )
    try {
      const raw = execFileSync("powershell", [
        "-NoProfile", "-Command",
        "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' 2>$null | Where-Object { $_.DisplayName -match '夸克|Quark' } | Select-Object -ExpandProperty InstallLocation",
      ], { encoding: "utf8", timeout: 5000, windowsHide: true })
      for (const line of raw.split("\n")) {
        const dir = line.trim()
        if (dir) out.push(path.win32.join(dir, "quark.exe"))
      }
    } catch { /* registry is optional */ }
  }
  if (platform === "darwin") out.push(...macAppCandidates(env, "Quark", "Quark"))
  return out
}

function edgeCandidates(env = process.env, platform = process.platform) {
  if (platform === "darwin") return macAppCandidates(env, "Microsoft Edge", "Microsoft Edge")
  return [
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  ]
}

function chromeCandidates(env = process.env, platform = process.platform) {
  if (platform === "darwin") return macAppCandidates(env, "Google Chrome", "Google Chrome")
  return [
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    env.LOCALAPPDATA ? path.win32.join(env.LOCALAPPDATA, "Google", "Chrome", "Application", "chrome.exe") : "",
  ]
}

/** Exposed so the platform candidate lists can be checked without a browser. */
export function browserCandidates(kind = "auto", env = process.env, platform = process.platform) {
  switch (kind) {
    case "quark": return quarkCandidates(env, platform)
    case "edge": return edgeCandidates(env, platform)
    case "chrome": return chromeCandidates(env, platform)
    default: return [
      ...quarkCandidates(env, platform),
      ...edgeCandidates(env, platform),
      ...chromeCandidates(env, platform),
    ]
  }
}

const LABELS = { quark: "夸克浏览器", edge: "Microsoft Edge", chrome: "Google Chrome" }

export function findBrowser(kind = "auto", { env = process.env, platform = process.platform } = {}) {
  const wanted = kind === "auto" ? ["quark", "edge", "chrome"] : [kind]
  for (const k of wanted) {
    const exe = firstExisting(browserCandidates(k, env, platform))
    if (exe) return { exe, label: LABELS[k], kind: k }
  }
  throw new Error("没有找到夸克 / Edge / Chrome，请安装其中一个，或用 QUARK_PATH 指定路径")
}

export function defaultProfileDir(tag = "login") {
  return path.join(profileBaseDir(), `${tag}-${Date.now()}`)
}

/** A stable profile path, so a native Quark login survives a plugin restart. */
export function profileDirFor(tag) {
  const safe = String(tag ?? "account").replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 64) || "account"
  return path.join(profileBaseDir(), "profiles", safe)
}

function launchArgs({ port, profileDir, url, headless }) {
  const args = [
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profileDir}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-session-crashed-bubble",
    "--disable-features=Translate",
  ]
  if (headless) args.push("--headless=new", "--disable-gpu")
  args.push(url)
  return args
}

/**
 * Launch a browser with a debug port. The caller owns the child and should
 * call closeBrowser() when finished.
 */
export async function launchBrowser({ kind = "auto", url = LOGIN_URL, profileDir, port, headless = false } = {}) {
  const browser = findBrowser(kind)
  const profile = profileDir || defaultProfileDir("login")
  mkdirSync(profile, { recursive: true })
  const debugPort = port || await freePort(9333)
  const child = spawn(browser.exe, launchArgs({ port: debugPort, profileDir: profile, url, headless }), {
    detached: false,
    stdio: "ignore",
    windowsHide: false,
  })
  await waitForVersion(debugPort, 30000)
  return { ...browser, child, port: debugPort, profileDir: profile }
}

export async function closeBrowser(launched, { removeProfile = true } = {}) {
  try { launched?.child?.kill() } catch { /* ignore */ }
  // Chromium child windows can outlive the launcher process briefly.
  await sleep(300)
  if (removeProfile && launched?.profileDir) {
    try { rmSync(launched.profileDir, { recursive: true, force: true }) } catch { /* ignore */ }
  }
}

export function browserRunning(platform = process.platform) {
  if (platform === "win32") {
    try {
      const out = execFileSync("tasklist", ["/fi", "imagename eq quark.exe"], { encoding: "utf8", timeout: 4000, windowsHide: true })
      return /quark\.exe/i.test(out) && !/没有运行|No tasks/i.test(out)
    } catch {
      return false
    }
  }
  try {
    execFileSync("pgrep", ["-x", "Quark"], { encoding: "utf8", timeout: 4000 })
    return true
  } catch {
    return false
  }
}

/** The interesting cookies for a Kbot session. */
export function hasKbotCookies(cookies) {
  const names = new Set(cookies.map((c) => c.name))
  return names.has("__kuus") || names.has("__uus") || names.has("b-user-id")
}

/** A stable account key from the cookies, used until a real user id is known. */
export function accountKey(cookies) {
  const pick = cookies.find((c) => c.name === "__kuus")
    || cookies.find((c) => c.name === "__uus")
    || cookies.find((c) => c.name === "b-user-id")
  const raw = pick ? `${pick.name}=${pick.value}` : cookies.map((c) => `${c.name}`).sort().join(",")
  let h = 0
  for (let i = 0; i < raw.length; i++) h = (h * 31 + raw.charCodeAt(i)) >>> 0
  return `quark-${h.toString(16).padStart(8, "0")}`
}

/**
 * Read the Kbot page's own view of the session. Kbot exposes a small
 * __QIANWEN_CHAT_SDK__ object whose checkLogin() is the most reliable signal;
 * the storage dump is used to find a display name when it is there.
 */
export async function readKbotState(cdp) {
  return await cdp.evaluate(`
    const storage = {};
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (/user|member|account|login|uid|nickname|avatar|model-state/i.test(k)) {
          const v = String(localStorage.getItem(k) ?? "");
          if (v.length < 6000) storage[k] = v;
        }
      }
    } catch {}
    let login = null;
    try { login = await window.__QIANWEN_CHAT_SDK__?.checkLogin?.(); } catch {}
    if (typeof login !== "boolean") {
      try { login = await window.__chatSDKInstance__?.checkLogin?.(); } catch {}
    }
    const api = window.__qianwenChatAPI?.sharedValues?.chatAPI;
    let user = api?.state?.userInfo ?? null;
    let account = null;
    try {
      const r = await chrome.account.getUserInfo({});
      if (r?.data) {
        account = r.data;
        user = {
          ...(user || {}),
          userId: String(r.data.uId || user?.userId || ""),
          userNick: r.data.nickname || r.data.nickName || user?.userNick || "",
          nickname: r.data.nickname || user?.nickname || "",
          phone: r.data.security_mobile || user?.phone || "",
          avatar: r.data.avatar_url || user?.avatar || "",
          utdid: r.data.utdId || "",
        };
      }
    } catch { /* chrome.account is only in the real Quark shell */ }
    if (!user) {
      for (const key of ["__QBOT_USER__", "__USER_INFO__", "__userInfo", "__INITIAL_STATE__"]) {
        const v = window[key];
        if (v && typeof v === "object") { try { user = JSON.parse(JSON.stringify(v)); break } catch {} }
      }
    }
    return {
      href: location.href,
      title: document.title,
      login: typeof login === "boolean" ? login : null,
      cookie: document.cookie,
      storage,
      user,
      account,
      sessionId: api?.state?.currentSessionId ?? "",
      modelState: (() => { try { return localStorage.getItem("qk-search-bar-model-state") } catch { return null } })(),
      utdid: (() => { try { return window.__chatSDKInstance__?.getUtdId?.() ?? null } catch { return null } })(),
    };
  `)
}

/**
 * Wait until the user has finished signing in. Returns the cookies and the
 * page state. The caller keeps the browser open for the request bridge.
 */
export async function waitForLogin(port, { cdp: provided, timeoutMs = 8 * 60_000, signal, onTick } = {}) {
  let cdp = provided
  if (!cdp) {
    for (let i = 0; i < 60; i++) {
      if (signal?.aborted) throw Object.assign(new Error("登录已取消"), { aborted: true })
      try {
        cdp = (await connect(port, "kbot.quark.cn")).cdp
        break
      } catch {
        await sleep(500)
      }
    }
  }
  if (!cdp) throw new Error("Kbot 页面没有打开，请确认浏览器窗口已加载 kbot.quark.cn")

  const until = Date.now() + timeoutMs
  let last
  while (Date.now() < until) {
    if (signal?.aborted) {
      throw Object.assign(new Error("登录已取消"), { aborted: true, cookies: await cdp.cookies().catch(() => []) })
    }
    try {
      last = await readKbotState(cdp)
      const cookies = await cdp.cookies()
      const signedIn = last.login === true || (hasKbotCookies(cookies) && last.login !== false)
      if (signedIn) return { cdp, state: last, cookies, port }
      onTick?.({ state: last, cookies })
    } catch {
      // A navigation can replace the execution context. The CDP connection
      // and the page target stay the same, so keep polling it; reconnecting
      // would lose the Fetch interceptor that keeps /work alive.
    }
    await sleep(1500)
  }
  throw new Error("登录超时：8 分钟内没有检测到已登录的 Kbot 会话")
}
