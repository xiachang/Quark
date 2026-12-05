// One signed-in Kbot session per account.
//
// The session is a real Quark window with a debug port. Kbot's chat request
// needs Quark's signing bridge, so the window is not just for login: it stays
// alive (usually minimized) and the bridge drives its chat controller.
import { launchBrowser, closeBrowser, waitForLogin, readKbotState, accountKey, profileDirFor } from "./quark.mjs"
import { connect, sleep } from "./cdp.mjs"
import { waitForChatReady, ensureHelper } from "./bridge.mjs"
import { LOGIN_URL, profileBaseDir } from "./config.mjs"
import { existsSync, readdirSync, readFileSync } from "node:fs"
import path from "node:path"

const sessions = new Map()

const PROFILE_BASE = profileBaseDir()

/**
 * Browser-login accounts created before profileDir was stored still left their
 * native Quark profile on disk. Find the one whose localStorage names this
 * account, so Agent authorization survives a plugin restart.
 */
export function findNativeProfile(uid) {
  if (!uid) return null
  const candidates = []
  for (const dir of [PROFILE_BASE, path.join(PROFILE_BASE, "profiles")]) {
    try {
      for (const name of readdirSync(dir)) if (name !== "profiles") candidates.push(path.join(dir, name))
    } catch { /* no dir yet */ }
  }
  const needle = Buffer.from(String(uid))
  for (const dir of candidates) {
    const leveldb = path.join(dir, "Default", "Local Storage", "leveldb")
    if (!existsSync(leveldb)) continue
    try {
      for (const f of readdirSync(leveldb)) {
        const buf = readFileSync(path.join(leveldb, f))
        if (buf.includes(needle)) return dir
      }
    } catch { /* locked or unreadable */ }
  }
  return null
}

function parseUser(state) {
  const candidates = []
  if (state?.user) candidates.push(state.user)
  for (const raw of Object.values(state?.storage ?? {})) {
    if (typeof raw !== "string" || !raw.trim()) continue
    try { candidates.push(JSON.parse(raw)) } catch { /* not json */ }
  }
  const found = {}
  // The web app records the signed-in Quark account even when the native
  // chrome.account bridge has no identity (cookie-imported sessions).
  for (const raw of Object.values(state?.storage ?? {})) {
    if (typeof raw !== "string" || !raw.trim()) continue
    try {
      const v = JSON.parse(raw)
      if (v?.userId && !found.uid) found.uid = String(v.userId)
      if (v?.uId && !found.uid) found.uid = String(v.uId)
      if (v?.nickname && !found.name) found.name = String(v.nickname)
      if (v?.userNick && !found.name) found.name = String(v.userNick)
      if (v?.phone && !found.phone) found.phone = String(v.phone)
    } catch { /* not json */ }
  }
  const visit = (v, depth = 0) => {
    if (!v || typeof v !== "object" || depth > 5) return
    for (const [k, x] of Object.entries(v)) {
      if (typeof x === "string" || typeof x === "number") {
        if (/^(uid|uId|userId|user_id)$/i.test(k) && !found.uid) found.uid = String(x)
        if (/^(nickname|nickName|userNick|name|displayName)$/i.test(k) && !found.name) found.name = String(x)
        if (/^(phone|mobile|phoneNumber)$/i.test(k) && !found.phone) found.phone = String(x)
        if (/^(email)$/i.test(k) && !found.email) found.email = String(x)
      } else if (x && typeof x === "object") visit(x, depth + 1)
    }
  }
  for (const c of candidates) visit(c)
  return found
}

export function makeBinding(cookies, state) {
  const user = parseUser(state)
  const id = user.uid || user.phone || user.email || accountKey(cookies)
  const name = user.name || user.phone || user.email || user.uid || id
  return {
    version: 1,
    accountId: String(id),
    name: String(name),
    uid: user.uid ? String(user.uid) : "",
    phone: user.phone ? String(user.phone) : "",
    email: user.email ? String(user.email) : "",
    cookies: cookies.map((c) => ({
      domain: c.domain,
      name: c.name,
      value: c.value,
      path: c.path || "/",
      expires: c.expires,
      secure: !!c.secure,
      httpOnly: !!c.httpOnly,
      sameSite: c.sameSite,
    })),
    createdAt: new Date().toISOString(),
  }
}

export function bindingOf(auth) {
  if (!auth) throw Object.assign(new Error("请先登录夸克 Kbot 账号"), { signIn: "expired" })
  // The login methods put a JSON binding in auth.key; a plain pasted cookie
  // is wrapped by the paste method before it reaches here.
  const raw = auth.type === "api" ? auth.key : auth.access
  if (typeof raw !== "string" || !raw.trim()) {
    throw Object.assign(new Error("夸克 Kbot 登录信息为空，请重新登录"), { signIn: "expired" })
  }
  let binding
  try { binding = JSON.parse(raw) } catch {
    throw Object.assign(new Error("夸克 Kbot 登录信息已损坏，请重新登录"), { signIn: "expired" })
  }
  if (!binding?.cookies?.length) {
    throw Object.assign(new Error("夸克 Kbot 登录信息缺少 Cookie，请重新登录"), { signIn: "expired" })
  }
  return binding
}

const ROUTE_HOOK = String.raw`
(() => {
  const blocked = (u) => typeof u === "string" && u.includes("/quarkchat");
  try {
    const p = history.pushState.bind(history);
    history.pushState = function (s, t, u) { if (blocked(u)) return; return p(s, t, u); };
    const r = history.replaceState.bind(history);
    history.replaceState = function (s, t, u) { if (blocked(u)) return; return r(s, t, u); };
    const a = Location.prototype.assign;
    Location.prototype.assign = function (u) { if (blocked(u)) return; return a.call(this, u); };
    const rp = Location.prototype.replace;
    Location.prototype.replace = function (u) { if (blocked(u)) return; return rp.call(this, u); };
  } catch (e) { window.__magpieRouteHookError = String(e); }
  // Make the QR login window open by itself; harmless when already signed in.
  let tries = 0;
  const clickLogin = () => {
    if (tries++ > 40) return;
    const b = [...document.querySelectorAll("button")].find((e) => (e.innerText || "").trim() === "登录");
    if (b) { try { b.click(); } catch {} }
  };
  const timer = setInterval(clickLogin, 1500);
  setTimeout(() => clearInterval(timer), 60_000);
})();
`

/**
 * Keep the Kbot page alive without showing a window in the user's face.
 *
 * Kbot's Agent answers are delivered by the page's own polling loop. A
 * minimized or occluded Chromium window throttles timers, which leaves the
 * answer stuck at status "generating" forever. Focus emulation keeps the page
 * treated as visible, and parking the window off-screen keeps it out of the
 * way without marking it minimized.
 */
export async function keepPageActive(cdp) {
  try { await cdp.send("Emulation.setFocusEmulationEnabled", { enabled: true }, 4000) } catch { /* older Chromium */ }
  try { await cdp.send("Page.setWebLifecycleState", { state: "active" }, 4000) } catch { /* optional */ }
  try {
    const { windowId } = await cdp.send("Browser.getWindowForTarget")
    await cdp.send("Browser.setWindowBounds", { windowId, bounds: { windowState: "normal" } })
    await cdp.send("Browser.setWindowBounds", {
      windowId,
      bounds: { left: -10000, top: -10000, width: 1000, height: 760 },
    })
  } catch { /* window bounds are best-effort */ }
}

export async function prepareKbotPage(cdp) {
  await cdp.send("Page.enable")
  // /work is the only route that mounts the chat controller in a plain tab.
  // After login the app tries to route to /quarkchat, which stays blank
  // outside Quark's special sidebar; block that navigation and keep /work.
  await cdp.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] })
  cdp.on(async (msg) => {
    if (msg.method !== "Fetch.requestPaused") return
    const url = msg.params.request.url
    try {
      if (url.includes("/quarkchat")) {
        await cdp.send("Fetch.failRequest", { requestId: msg.params.requestId, errorReason: "Aborted" })
      } else {
        await cdp.send("Fetch.continueRequest", { requestId: msg.params.requestId })
      }
    } catch { /* page/target may be closing */ }
  })
  try {
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: ROUTE_HOOK })
  } catch { /* older Chromium */ }
  await cdp.send("Page.navigate", { url: LOGIN_URL })
  await sleep(1000)
}

export class QuarkSession {
  constructor(binding) {
    this.binding = binding
    this.accountId = binding.accountId
    this.launched = null
    this.cdp = null
    this.readyPromise = null
    this.lastUsed = Date.now()
    // Kbot needs Quark's native security guard, but not a visible window.
    // Quark's headless mode exposes the same chrome.* APIs (verified with
    // --headless=new); QUARK_HEADLESS=0 keeps a visible window for debugging.
    this.headless = process.env.QUARK_HEADLESS !== "0"
  }

  async ready(signal) {
    this.lastUsed = Date.now()
    if (this.cdp && !this.cdp.closed) {
      try {
        // A closed WebSocket can take a moment to report itself. Ask the page
        // for one cheap value so a dead connection is discovered before a
        // chat request is handed to it.
        await this.cdp.send("Runtime.evaluate", {
          expression: "1",
          returnByValue: true,
        }, 4000)
        return this
      } catch {
        this.reset()
      }
    } else if (this.cdp) {
      this.reset()
    }
    if (!this.readyPromise) {
      this.readyPromise = this.#open(signal).catch((e) => {
        this.readyPromise = null
        throw e
      })
    }
    return await this.readyPromise
  }

  reset() {
    try { this.cdp?.close() } catch { /* ignore */ }
    this.cdp = null
    this.launched = null
    this.readyPromise = null
  }

  async #open(signal) {
    // A window opened by the login flow is already signed in; keep it.
    if (this.launched && this.cdp && !this.cdp.closed) {
      await waitForChatReady(this.cdp, { timeoutMs: 20_000 })
      return this
    }
    const native = this.binding.profileDir
      || this.profileDir
      || findNativeProfile(this.binding.uid)
      || profileDirFor(this.accountId)
    this.profileDir = native
    const launched = await launchBrowser({
      kind: "quark",
      url: "about:blank",
      // A browser-login account keeps the profile the user signed in to;
      // cookie imports get a stable profile so a later native sign-in sticks.
      profileDir: native,
      headless: this.headless,
    })
    this.launched = launched
    try {
      const { cdp } = await connect(launched.port, "about:blank")
      this.cdp = cdp
      await cdp.send("Network.enable").catch(() => {})
      for (const c of this.binding.cookies ?? []) {
        try { await cdp.setCookie(c) } catch { /* a cookie with a bad domain is skipped */ }
      }
      await prepareKbotPage(cdp)
      // The browser may reuse an existing Quark process; recover the Kbot
      // target by URL rather than assuming the about:blank tab navigated.
      const page = await waitForKbotTarget(launched.port, 25_000)
      if (page && page.webSocketDebuggerUrl && page.webSocketDebuggerUrl !== cdp.ws.url) {
        cdp.close()
        const fresh = await connect(launched.port, "kbot.quark.cn")
        this.cdp = fresh.cdp
        await prepareKbotPage(this.cdp)
      }
      await waitForChatReady(this.cdp, { timeoutMs: 30_000 })
      await ensureHelper(this.cdp)
      await keepPageActive(this.cdp)
      return this
    } catch (e) {
      await this.close()
      if (e?.signIn) throw e
      throw Object.assign(new Error(`夸克 Kbot 会话启动失败：${e?.message ?? e}`), { signIn: "expired" })
    }
  }

  state() {
    return this.cdp ? readKbotState(this.cdp).catch(() => null) : Promise.resolve(null)
  }

  async close() {
    try { this.cdp?.close() } catch { /* ignore */ }
    this.cdp = null
    if (this.launched) {
      await closeBrowser(this.launched, { removeProfile: false })
      this.launched = null
    }
  }
}

async function waitForKbotTarget(port, timeoutMs) {
  const until = Date.now() + timeoutMs
  while (Date.now() < until) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()
      const page = list.find((t) => t.type === "page" && t.url.includes("kbot.quark.cn"))
      if (page) return page
    } catch { /* not up */ }
    await sleep(400)
  }
  return null
}

export function sessionFor(auth) {
  const binding = bindingOf(auth)
  let s = sessions.get(binding.accountId)
  if (!s) {
    s = new QuarkSession(binding)
    sessions.set(binding.accountId, s)
  }
  return s
}

/** Called by the browser-login method: adopt the window that just signed in. */
export function adoptLogin(accountId, binding, { cdp, launched }) {
  const s = new QuarkSession(binding)
  s.cdp = cdp
  s.launched = launched
  sessions.set(accountId, s)
  return s
}

export async function closeAllSessions() {
  for (const s of sessions.values()) await s.close()
  sessions.clear()
}

export { sessions }
