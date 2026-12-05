// Supplies the WSG values Kbot's signed requests need, without keeping a
// browser open permanently.
//
// The values come from Quark's native bridge:
//   - chrome.publicParamsPrivate.ucParams("utmtxssnnnvebipfdnfrkp")
//       → kp (kps_wg), ut, mt, xs (usable as sign_wg), bi, fr, pf, ve
//   - chrome.quarkWirelessSecurityGuardPrivate.sign(text, "quark")
//       → the JS `sign` for the request URL
// Both live only inside a Quark process. The signed URLs built from them stay
// valid for a while after the process exits (measured: still OK 2+ minutes
// later), so this module runs a headless Quark only when a sign is needed and
// no fresh values are cached, and shuts it down after a short idle period.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import path from "node:path"
import { profileBaseDir } from "./config.mjs"
import { launchBrowser, closeBrowser } from "./quark.mjs"
import { connect, sleep, Cdp, httpJson } from "./cdp.mjs"
import { prepareKbotPage } from "./session.mjs"
import { waitForChatReady } from "./bridge.mjs"

const CACHE_BASE = path.join(profileBaseDir(), "wsg")
// A harvested WSG set is trusted this long; then the next sign re-harvests.
const FRESH_MS = 2 * 60_000
// The headless browser stays up this long after the last use, so a burst of
// requests does not start and stop it repeatedly.
const IDLE_MS = 90_000

const UC_SCRIPT = `
const call = (p) => new Promise((res) => { try { chrome.publicParamsPrivate.ucParams(p, (v) => res(v)) } catch (e) { res({ err: String(e) }) } });
const account = () => new Promise((res) => { try { chrome.account.getUserInfo({ vCode: Date.now(), requireAvatarData: false }, (v) => res(v?.data ?? v)) } catch (e) { res(null) } });
const [uc, acct] = await Promise.all([call("utmtxssnnnvebipfdnfrkp"), account()]);
// A chat needs a server-side session; create one through the page's own
// controller so direct calls have a session_id/topic_id to use.
let session = null;
try {
  const a = window.__qianwenChatAPI?.sharedValues?.chatAPI;
  if (a) {
    if (!a.state.currentSessionId) await a.controller.createSession();
    await new Promise((r) => setTimeout(r, 800));
    session = { sessionId: a.state.currentSessionId || "" };
  }
} catch (e) { session = { err: String(e) }; }
return { uc, acct, session };
`

const SIGN_SCRIPT = `
const sign = (t, s) => new Promise((res) => { try { chrome.quarkWirelessSecurityGuardPrivate.sign(t, s, (v) => res(v)) } catch (e) { res(null) } });
return await sign(%TEXT%, %SALT%);
`

/** Parse the Quark Settings → 个人中心 → 额度管理 page text into a quota. */
export function parseQuotaText(text) {
  const t = String(text || "")
  const toNum = (s) => Number(String(s).replace(/,/g, ""))
  const balanceMatch = t.match(/当前订阅\s*\n\s*([\d,]+)/) || t.match(/([\d,]+)\s*\n\s*当前可用额度/)
  const planMatch = t.match(/当前可用额度\s*\n\s*([^\n]+)/)
  const windows = []
  for (const label of ["5 小时限额", "7 天限额"]) {
    const escaped = label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
    const m = t.match(new RegExp(escaped + "\\s*\\n\\s*剩余\\s*(\\d+)%\\s*\\n\\s*([^\\n]*)"))
    if (m) windows.push({ name: label, remainingPct: Number(m[1]), note: (m[2] || "").trim() })
  }
  return {
    balance: balanceMatch ? toNum(balanceMatch[1]) : null,
    plan: planMatch ? planMatch[1].trim() : null,
    windows,
  }
}

function cachePath(accountId) {
  const safe = String(accountId ?? "default").replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 64)
  return path.join(CACHE_BASE, `${safe}.json`)
}

export function loadWsg(accountId) {
  const p = cachePath(accountId)
  if (!existsSync(p)) return null
  try {
    const j = JSON.parse(readFileSync(p, "utf8"))
    if (!j?.uc?.kp || !j?.uc?.xs) return null
    return j
  } catch {
    return null
  }
}

export function saveWsg(accountId, wsg) {
  mkdirSync(CACHE_BASE, { recursive: true })
  writeFileSync(cachePath(accountId), JSON.stringify(wsg, null, 2), "utf8")
}

export function wsgAge(wsg) {
  if (!wsg?.harvestedAt) return Infinity
  return Date.now() - wsg.harvestedAt
}

/**
 * One-shot harvest: run headless Quark briefly and return fresh WSG values
 * (ucParams + chrome.account kps_wg/sign_wg/vcode).
 */
export async function harvestWsg({ profileDir, timeoutMs = 60_000 }) {
  const s = new WsgSigner({ accountId: `harvest-${Date.now()}`, profileDir })
  try {
    return await s.ensureFresh()
  } finally {
    await s.close().catch(() => {})
  }
}

/**
 * A signer bound to one account. It keeps a headless Quark alive only while
 * signs are actually needed (plus a short idle window), and caches the
 * ucParams so request building does not need the browser at all.
 */
export class WsgSigner {
  constructor({ accountId, profileDir }) {
    this.accountId = accountId
    this.profileDir = profileDir
    this.wsg = loadWsg(accountId)
    this.launched = null
    this.cdp = null
    this.lastUsed = 0
    this.starting = null
    this.stopTimer = null
  }

  get uc() {
    return this.wsg?.uc
  }

  isFresh() {
    return !!this.wsg?.uc?.kp && wsgAge(this.wsg) < FRESH_MS
  }

  /** Start (or reuse) the headless signing browser. */
  async #browser() {
    if (this.cdp && !this.cdp.closed) {
      this.lastUsed = Date.now()
      return this.cdp
    }
    if (!this.profileDir || !existsSync(this.profileDir)) {
      throw new Error("没有可用的夸克原生配置，无法生成签名参数。请先用「打开夸克浏览器登录」添加账号。")
    }
    if (!this.starting) {
      this.starting = (async () => {
        // Quark is a process singleton: a second launch with the same profile
        // forwards to the running instance and exits, taking our debug port
        // with it. Reuse an existing debuggable instance on the common ports
        // before starting one.
        const cdp = await this.#attachExisting()
        if (cdp) {
          this.cdp = cdp
          this.#scheduleStop()
          return cdp
        }
        const launched = await launchBrowser({ kind: "quark", url: "about:blank", profileDir: this.profileDir, headless: true })
        const fresh = (await connect(launched.port, "about:blank")).cdp
        await prepareKbotPage(fresh)
        await waitForChatReady(fresh, { timeoutMs: 60_000 })
        this.launched = launched
        this.cdp = fresh
        this.#scheduleStop()
        return fresh
      })().catch((e) => {
        this.starting = null
        throw e
      })
    }
    return await this.starting
  }

  /** Attach to a Quark that is already running with a debug port, if its
   * profile matches ours. Returns a CDP connection or null. */
  async #attachExisting() {
    for (const port of [9333, 9334, 9335, 9336]) {
      let version
      try {
        version = await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(1500) }).then((r) => r.json())
      } catch { continue }
      // /json/version keys contain hyphens ("User-Agent"), not camelCase.
      const ua = version?.["User-Agent"] ?? version?.UserAgent ?? ""
      const browser = version?.Browser ?? ""
      if (!/QuarkPC|Quark/i.test(`${ua} ${browser}`)) continue
      let cdp
      try {
        cdp = (await connect(port, "kbot.quark.cn/work")).cdp
      } catch {
        try {
          cdp = (await connect(port, "about:blank")).cdp
        } catch { continue }
      }
      this.attachedPort = port
      return cdp
    }
    return null
  }

  #scheduleStop() {
    if (this.stopTimer) clearTimeout(this.stopTimer)
    this.stopTimer = setTimeout(() => {
      this.stopTimer = null
      this.#stop()
    }, IDLE_MS)
    // Do not keep the plugin host alive for this timer.
    if (typeof this.stopTimer.unref === "function") this.stopTimer.unref()
  }

  async #stop() {
    try { this.cdp?.close() } catch { /* ignore */ }
    this.cdp = null
    if (this.attachedPort != null) {
      // We attached to a browser we did not start; leave it running.
      this.attachedPort = null
      this.starting = null
      return
    }
    if (this.launched) {
      await closeBrowser(this.launched, { removeProfile: false })
      this.launched = null
    }
    this.starting = null
  }

  async close() {
    if (this.stopTimer) clearTimeout(this.stopTimer)
    this.stopTimer = null
    await this.#stop()
  }

  /** Fresh ucParams + account signing material, harvesting when stale. */
  async ensureFresh() {
    this.lastUsed = Date.now()
    if (this.isFresh()) return this.wsg
    const cdp = await this.#browser()
    const got = await cdp.evaluate(UC_SCRIPT, 20_000)
    const uc = got?.uc
    if (!uc?.kp || !uc?.xs) {
      throw new Error(`夸克签名参数获取失败：${uc?.err ?? "ucParams 为空"}`)
    }
    // kps_wg / sign_wg / vcode come from chrome.account.getUserInfo (module
    // 23644): the page's own requests use these, not uc.xs.
    const acct = got?.acct ?? {}
    this.wsg = {
      uc,
      kps_wg: acct.kps_wg ?? uc.kp,
      sign_wg: acct.sign_wg ?? "",
      vcode: String(acct.vcode ?? Date.now()),
      ut: acct.utdId ?? uc.ut,
      harvestedAt: Date.now(),
    }
    if (!this.wsg.sign_wg) {
      throw new Error("夸克账号缺少 sign_wg，请重新登录夸克 Kbot 账号")
    }
    this.wsg.sessionId = got?.session?.sessionId ?? ""
    saveWsg(this.accountId, this.wsg)
    this.#scheduleStop()
    return this.wsg
  }

  /** The JS `sign` for a request URL. Needs the native API, so the headless
   * browser must be up; it is closed automatically after the idle window. */
  async sign(text, salt = "quark") {
    this.lastUsed = Date.now()
    const cdp = await this.#browser()
    const expression = SIGN_SCRIPT
      .replace("%TEXT%", JSON.stringify(text))
      .replace("%SALT%", JSON.stringify(salt))
    const out = await cdp.evaluate(expression, 20_000)
    if (typeof out !== "string" || !out) {
      throw new Error("夸克签名失败（quarkWirelessSecurityGuardPrivate.sign 无返回）")
    }
    this.#scheduleStop()
    return out
  }

  /**
   * Read the real subscription quota from Quark's own 设置 → 个人中心 → 额度管理
   * page (chrome://quark-settings). Kbot's chat state only exposes totalRemaining
   * (-1 for trial), while this page renders the actual balance and per-window
   * limits. The API behind it is wg-encrypted, so we scrape the rendered page in
   * a separate tab of the same headless browser, then close the tab. The browser
   * itself is closed after the idle window.
   */
  async readQuota() {
    this.lastUsed = Date.now()
    const cdp = await this.#browser()
    const port = this.launched?.port ?? this.attachedPort
    if (!port) throw new Error("夸克浏览器端口不可用，无法读取额度")
    let targetId = null
    let tab = null
    try {
      ;({ targetId } = await cdp.send("Target.createTarget", { url: "chrome://quark-settings" }))
      let page = null
      for (let i = 0; i < 60; i++) {
        await sleep(500)
        try {
          const list = await httpJson(`http://127.0.0.1:${port}/json/list`, 3000)
          page = list.find((t) => t.id === targetId)
          if (page?.webSocketDebuggerUrl) break
        } catch { /* not up yet */ }
      }
      if (!page?.webSocketDebuggerUrl) throw new Error("额度设置页没有打开")
      tab = new Cdp(page.webSocketDebuggerUrl)
      await tab.ready
      await tab.send("Runtime.enable")

      let text = ""
      for (let i = 0; i < 40; i++) {
        await sleep(500)
        text = await tab.evaluate('return document.body ? document.body.innerText : ""', 8000).catch(() => "")
        if (text && text.includes("额度管理")) break
      }
      await tab.evaluate(`
        const els = [...document.querySelectorAll("*")].filter((e) => e.children.length === 0 && (e.textContent || "").trim() === "额度管理");
        if (els[0]) { els[0].click(); return true } return false
      `, 8000).catch(() => false)
      for (let i = 0; i < 24; i++) {
        await sleep(500)
        text = await tab.evaluate('return document.body ? document.body.innerText : ""', 8000).catch(() => "")
        if (text.includes("当前订阅") || text.includes("当前可用额度") || text.includes("小时限额")) break
      }
      const quota = parseQuotaText(text)
      quota.raw = String(text).slice(0, 1500)
      this.#scheduleStop()
      return { href: "chrome://quark-settings", quota }
    } finally {
      try { tab?.close() } catch { /* ignore */ }
      if (targetId) { try { await cdp.send("Target.closeTarget", { targetId }) } catch { /* ignore */ } }
    }
  }
}

const signers = new Map()

export function signerFor({ accountId, profileDir }) {
  let s = signers.get(accountId)
  if (!s) {
    s = new WsgSigner({ accountId, profileDir })
    signers.set(accountId, s)
  }
  return s
}

export async function closeAllSigners() {
  for (const s of signers.values()) await s.close().catch(() => {})
  signers.clear()
}
