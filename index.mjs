// Magpie provider plugin: Quark Kbot.
//
// Kbot has no public API, and its requests are signed by Quark's native
// security bridge (kps_wg/sign_wg + a WSG `sign`). Instead of keeping a Quark
// window open for every call, this plugin talks to Kbot over plain HTTP: it
// borrows the native signing material by briefly starting a headless Quark
// when the cached values go stale (lib/signer.mjs), then signs and sends the
// request itself (lib/direct.mjs). The result is exposed to Magpie as an
// OpenAI compatible provider. Agent tasks are created with a signed
// /api/v2/chat POST and polled through /api/v1/chat/snap + session/req/detail.
import {
  PROVIDER_ID,
  PROVIDER_NAME,
  FALLBACK_MODELS,
  DEFAULT_MODEL,
  AGENT_MODEL,
  AGENT_API_MODEL,
  KBOT_AGENT_API,
} from "./lib/config.mjs"
import { connect, sleep } from "./lib/cdp.mjs"
import { launchBrowser, closeBrowser, waitForLogin, defaultProfileDir } from "./lib/quark.mjs"
import { readQuarkCookies, ProfileLocked, AppBoundEncryption } from "./lib/cookies.mjs"
import {
  prepareKbotPage,
  makeBinding,
  bindingOf,
  findNativeProfile,
} from "./lib/session.mjs"
import {
  waitForChatReady,
  deltaFromSnapshot,
} from "./lib/bridge.mjs"
import {
  promptForMessages,
  sseChunk,
  sseDone,
  completionJson,
  errorJson,
  newRequestId,
} from "./lib/kbot-api.mjs"
import { chatRequest, chatBody, parseSse, agentSnapBody, reqDetail, SNAP_PATH } from "./lib/direct.mjs"
import { signerFor, harvestWsg, saveWsg as saveWsgTo, closeAllSigners } from "./lib/signer.mjs"

const CHAT_TIMEOUT_MS = 5 * 60_000
// Magpie's gateway cancels a call at 3 minutes; return our own error first so
// the user sees why instead of a bare 499.
const AGENT_TIMEOUT_MS = 150_000

// Magpie session id -> { kbotSessionId, turns }
const chatSessions = new Map()

// accountId -> { at, st } cached Kbot quota read (a headless read is not free).
const quotaCache = new Map()
const QUOTA_TTL_MS = 5 * 60_000

function magpieSessionKey(accountId, sessionId) {
  return `${accountId}::${sessionId || "default"}`
}

function parseCookieHeader(header) {
  const out = []
  for (const part of String(header ?? "").split(";")) {
    const i = part.indexOf("=")
    if (i <= 0) continue
    const name = part.slice(0, i).trim()
    const value = part.slice(i + 1).trim()
    if (!name) continue
    out.push({
      domain: ".quark.cn",
      name,
      value,
      path: "/",
      expires: -1,
      secure: false,
      httpOnly: false,
      sameSite: undefined,
    })
  }
  // b-user-id is scoped to kbot.quark.cn; keep an extra copy there.
  const bid = out.find((c) => c.name === "b-user-id")
  if (bid) out.push({ ...bid, domain: "kbot.quark.cn" })
  return out
}

async function browserLogin(_inputs, { signal } = {}) {
  let launched
  try {
    // Every login opens a brand-new, signed-out Quark profile. This means
    // adding another account always shows the QR code instead of silently
    // reopening the account that is already signed in.
    try { await closeAllSigners() } catch { /* stop background signers */ }
    const profileDir = defaultProfileDir("login")
    launched = await launchBrowser({ kind: "quark", url: "about:blank", profileDir })
    const { cdp } = await connect(launched.port, "about:blank")
    // Belt and braces: wipe any cookie/state a reused profile might hold, so
    // the window cannot land on an already-signed-in Kbot page.
    try { await cdp.send("Network.enable") } catch { /* ignore */ }
    try { await cdp.send("Network.clearBrowserCookies") } catch { /* ignore */ }
    try { await cdp.send("Network.clearBrowserCache") } catch { /* ignore */ }
    for (const origin of ["https://kbot.quark.cn", "https://quark.cn", "https://passport.quark.cn", "https://chat-quark2.qianwen.com"]) {
      try { await cdp.send("Storage.clearDataForOrigin", { origin, storageTypes: "all" }) } catch { /* ignore */ }
    }
    await prepareKbotPage(cdp)
    const { state, cookies } = await waitForLogin(launched.port, {
      cdp,
      signal,
      timeoutMs: 8 * 60_000,
    })
    await waitForChatReady(cdp, { timeoutMs: 30_000 })
    const binding = makeBinding(cookies, state)
    binding.profileDir = launched.profileDir
    binding.source = "browser-login"
    // The sign-in window was only needed for the QR code; the profile keeps
    // the native login. Direct mode needs nothing else — WSG values are
    // harvested on demand.
    try { cdp.close() } catch { /* ignore */ }
    await closeBrowser(launched, { removeProfile: false })
    return {
      type: "success",
      key: JSON.stringify(binding),
      accountId: binding.accountId,
      metadata: {
        email: binding.name,
        uid: binding.uid,
        source: "browser-login",
      },
    }
  } catch (e) {
    if (launched) await closeBrowser(launched, { removeProfile: true })
    return { type: "failed", error: String(e?.message ?? e).slice(0, 500) }
  }
}

async function reuseInstalledBrowser() {
  let cookies
  try {
    cookies = readQuarkCookies()
  } catch (e) {
    if (e instanceof ProfileLocked) {
      return {
        type: "failed",
        error: "夸克浏览器正在运行，无法读取它的登录数据。请先完全退出夸克浏览器后重试，或改用「打开夸克浏览器登录」。",
      }
    }
    if (e instanceof AppBoundEncryption) {
      return {
        type: "failed",
        error: "本机夸克使用了应用绑定加密，不能直接读取 Cookie。请改用「打开夸克浏览器登录」。",
      }
    }
    return { type: "failed", error: String(e?.message ?? e).slice(0, 500) }
  }
  if (!cookies.length) {
    return { type: "failed", error: "没有在本机夸克浏览器里找到登录 Cookie，请先在夸克中登录 Kbot。" }
  }
  // Direct mode signs through Quark's native bridge, so the account needs the
  // installed browser's profile (its native login). Verify that it can sign
  // before accepting the account.
  const base = makeBinding(cookies, {})
  base.profileDir = findNativeProfile(base.uid) || ""
  if (!base.profileDir) {
    return {
      type: "failed",
      error: "直接模式需要本机夸克的原生登录（用于请求签名）。请改用「打开夸克浏览器登录」。",
    }
  }
  try {
    await harvestWsg({ profileDir: base.profileDir })
    return {
      type: "success",
      key: JSON.stringify(base),
      accountId: base.accountId,
      metadata: { email: base.name, uid: base.uid, source: "installed-browser" },
    }
  } catch (e) {
    return { type: "failed", error: `夸克登录态不可用：${String(e?.message ?? e).slice(0, 460)}` }
  }
}

async function pasteCookieLogin(inputs) {
  const cookies = parseCookieHeader(inputs?.cookie)
  if (!cookies.length) return { type: "failed", error: "Cookie 为空，请粘贴包含 __kuus 或 __uus 的 Cookie。" }
  const base = makeBinding(cookies, {})
  base.profileDir = findNativeProfile(base.uid) || ""
  if (!base.profileDir) {
    return {
      type: "failed",
      error: "直接模式需要本机夸克的原生登录（用于请求签名）。请改用「打开夸克浏览器登录」。",
    }
  }
  try {
    await harvestWsg({ profileDir: base.profileDir })
    return {
      type: "success",
      key: JSON.stringify(base),
      accountId: base.accountId,
      metadata: { email: base.name, uid: base.uid, source: "cookie" },
    }
  } catch (e) {
    return { type: "failed", error: `Cookie 校验失败：${String(e?.message ?? e).slice(0, 460)}` }
  }
}

function cookieForHost(cookies, host) {
  return (cookies || []).filter((c) => {
    const d = c.domain || ""
    return host === d || host.endsWith(d) || (d.startsWith(".") && host.endsWith(d.slice(1)))
  }).map((c) => `${c.name}=${c.value}`).join("; ")
}

function randomKbotId() {
  const chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-"
  return Array.from({ length: 32 }, () => chars[Math.floor(Math.random() * chars.length)]).join("")
}

function headersOf(init) {
  try {
    return Object.fromEntries(new Headers(init?.headers ?? {}))
  } catch {
    return {}
  }
}

function isAgentModel(model) {
  return model === AGENT_MODEL || model === AGENT_API_MODEL
}

// Kbot answers a browser-agent request from a cookie-imported session with a
// login card instead of running the task. That session has web cookies but not
// Quark's native account, which the agent authorization needs.
const LOGIN_CARD = "[(login_card_1)]"
function loginCardError(text) {
  if (!String(text ?? "").includes(LOGIN_CARD)) return null
  return "Kbot Agent 需要完整的夸克浏览器登录（Cookie 导入的账号不支持 Agent）。请在 Magpie 中重新用「打开夸克浏览器登录」添加账号。"
}

function agentAnswerFromDetail(json) {
  const msgs = json?.data?.response_messages ?? []
  const parts = []
  for (const m of msgs) {
    const mime = String(m?.mime_type ?? "")
    if (!/^multi_load\//.test(mime) && !/^answer/.test(mime)) continue
    if (typeof m.content === "string" && m.content) parts.push(m.content)
  }
  return parts.join("")
}

/**
 * Drive an Agent task over plain HTTP. The page creates the task with one
 * signed /api/v2/chat POST, then polls /api/v1/chat/snap (snap_index 1,2,...);
 * each snapshot is an SSE frame whose multi_load card is the answer so far.
 * Yields incremental text deltas.
 */
async function* runAgentDeltas({ session, prompt, reqId, sessionId, topicId, timeout }) {
  const nativeProfile = session.binding.profileDir || findNativeProfile(session.binding.uid)
  const signer = signerFor({ accountId: session.accountId, profileDir: nativeProfile })
  const cookieHeader = cookieForHost(session.binding.cookies, "chat-quark2.qianwen.com")
  let wsg = await signer.ensureFresh()

  const startBody = chatBody({
    reqId, sessionId, topicId, model: AGENT_API_MODEL,
    messages: [{ mime_type: "text/plain", content: prompt, meta_data: {}, status: "complete" }],
  })
  const doStart = () => chatRequest({ wsg, signer, body: startBody, reqId, cookieHeader, signal: AbortSignal.timeout(timeout) })
  let start = await doStart()
  if ((start.status === 401 || start.status === 403) && nativeProfile) {
    const text = await start.text().catch(() => "")
    if (/EX01[0-9]|登录|sign/i.test(text)) {
      const fresh = await harvestWsg({ profileDir: nativeProfile }).catch(() => null)
      if (fresh) { saveWsgTo(session.accountId, fresh); wsg = fresh; start = await doStart() }
    }
  }
  if (!start.ok) {
    const t = await start.text().catch(() => "")
    throw Object.assign(new Error(`Kbot Agent 启动失败 HTTP ${start.status}: ${t.slice(0, 200)}`), { status: start.status })
  }

  const deadline = Date.now() + timeout
  let emitted = ""
  let lastSeen = ""
  let stable = 0
  let index = 0
  let sawContent = false
  const cleanDelta = (piece) => {
    let out = piece
    if (!sawContent) out = out.replace(/^[\r\n]+/, "")
    if (out) sawContent = true
    return out
  }
  try {
    while (Date.now() < deadline) {
      index += 1
      const snapBody = agentSnapBody({ reqId, sessionId, topicId, model: AGENT_API_MODEL, prompt, snapIndex: index })
      let res
      try {
        res = await chatRequest({ wsg, signer, body: snapBody, reqId, cookieHeader, path: SNAP_PATH, signal: AbortSignal.timeout(25_000) })
      } catch {
        await sleep(2500)
        continue
      }
      if (!res.ok) {
        await res.text().catch(() => {})
        await sleep(2500)
        continue
      }
      let complete = false
      try {
        for await (const frame of parseSse(res)) {
          const d = deltaFromSnapshot(emitted, frame.content)
          if (d.delta) { emitted = d.full; const out = cleanDelta(d.delta); if (out) yield out }
          if (frame.status === "complete" || frame.status === "finish") complete = true
        }
      } catch { /* transient frame error; keep polling */ }
      if (complete) break
      if (emitted) {
        if (emitted === lastSeen) stable += 1
        else { stable = 0; lastSeen = emitted }
        if (stable >= 2) break
      }
      await sleep(2500)
    }
  } finally {
    try { Promise.resolve(start.body?.cancel?.()).catch(() => {}) } catch { /* ignore */ }
  }

  // Backstop: the final answer lives in session/req/detail even if snap frames
  // never carried it.
  if (!emitted) {
    try {
      const res = await reqDetail({ wsg, signer, sessionId, reqId, cookieHeader, signal: AbortSignal.timeout(20_000) })
      const json = await res.json().catch(() => null)
      const answer = agentAnswerFromDetail(json)
      if (answer) {
        const d = deltaFromSnapshot(emitted, answer)
        if (d.delta) { emitted = d.full; const out = cleanDelta(d.delta); if (out) yield out }
      }
    } catch { /* ignore */ }
  }
}

async function handleAgent(session, { stream, model, prompt, key, existing, requestId, started }) {
  const reqId = requestId.replace(/^magpie-/, "agent-")
  const sessionId = randomKbotId()
  const topicId = randomKbotId()
  const timeout = AGENT_TIMEOUT_MS
  const id = `chatcmpl-${requestId}`
  const iterator = runAgentDeltas({ session, prompt, reqId, sessionId, topicId, timeout })
  // Agent runs are independent; keep a turns counter only for diagnostics.
  const remember = () => {
    if (existing) existing.turns += 1
  }

  if (!stream) {
    let content = ""
    try {
      const deadline = started + timeout
      while (Date.now() < deadline) {
        const { value, done } = await iterator.next()
        if (done) break
        content += value
      }
    } catch (e) {
      const msg = String(e?.message ?? e)
      return new Response(JSON.stringify(errorJson(msg)), {
        status: e?.signIn || /登录|login|401|403|签名/i.test(msg) ? 401 : 502,
        headers: { "content-type": "application/json" },
      })
    }
    remember()
    return new Response(JSON.stringify(completionJson({ id, model, content })), {
      headers: { "content-type": "application/json" },
    })
  }

  const encoder = new TextEncoder()
  let cancelled = false
  const responseStream = new ReadableStream({
    async start(controller) {
      controller.enqueue(encoder.encode(sseChunk({ id, model, role: "assistant" })))
      try {
        const deadline = started + timeout
        while (Date.now() < deadline && !cancelled) {
          const { value, done } = await iterator.next()
          if (done || cancelled) break
          if (value) controller.enqueue(encoder.encode(sseChunk({ id, model, content: value })))
        }
      } catch (e) {
        if (!cancelled) {
          controller.enqueue(encoder.encode(sseChunk({ id, model, content: `\n\n[Kbot Agent 错误: ${String(e?.message ?? e)}]` })))
        }
      }
      remember()
      if (!cancelled) {
        controller.enqueue(encoder.encode(sseChunk({ id, model, finishReason: "stop" })))
        controller.enqueue(encoder.encode(sseDone()))
        try { controller.close() } catch { /* already closed */ }
      }
    },
    cancel() {
      cancelled = true
      try { Promise.resolve(iterator.return?.()).catch(() => {}) } catch { /* ignore */ }
    },
  })
  return new Response(responseStream, {
    headers: {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache",
      connection: "keep-alive",
    },
  })
}

async function handleChat(session, init) {
  const body = JSON.parse(typeof init?.body === "string" ? init.body : "{}")
  // Magpie may hand the provider-prefixed id through; Kbot wants the bare id.
  const model = String(body.model || DEFAULT_MODEL).replace(/^quark\//, "")
  const messages = Array.isArray(body.messages) ? body.messages : []
  const stream = !!body.stream
  const headers = headersOf(init)
  const magpieSession = headers["x-quark-session"] || "default"
  const key = magpieSessionKey(session.accountId, magpieSession)
  const existing = chatSessions.get(key)
  // Agent tasks are stateless here: each task gets a fresh Kbot session and the
  // whole conversation is folded into the prompt, so context never depends on a
  // server-side session surviving between Magpie turns.
  const includeHistory = isAgentModel(model) ? true : !existing?.kbotSessionId

  const prompt = promptForMessages(messages, { includeHistory })
  if (!prompt.trim()) {
    return new Response(JSON.stringify(errorJson("消息为空")), {
      status: 400,
      headers: { "content-type": "application/json" },
    })
  }

  const requestId = newRequestId()
  const started = Date.now()
  const timeout = isAgentModel(model) ? AGENT_TIMEOUT_MS : CHAT_TIMEOUT_MS

  if (isAgentModel(model)) {
    return await handleAgent(session, { stream, model, prompt, key, existing, requestId, started })
  }

  const reqId = requestId.replace(/^magpie-/, "direct-")
  const sessionId = existing?.kbotSessionId || randomKbotId()
  const topicId = existing?.topicId || randomKbotId()
  const cookieHeader = cookieForHost(session.binding.cookies, "chat-quark2.qianwen.com")
  const kbotBody = chatBody({
    reqId,
    sessionId,
    topicId,
    model: isAgentModel(model) ? AGENT_API_MODEL : model,
    messages: [{ mime_type: "text/plain", content: prompt, meta_data: {}, status: "complete" }],
    enableSearch: !!body.enable_search,
  })

  let res
  const nativeProfile = session.binding.profileDir || findNativeProfile(session.binding.uid)
  try {
    const signer = signerFor({ accountId: session.accountId, profileDir: nativeProfile })
    const wsg = await signer.ensureFresh()
    res = await chatRequest({
      wsg,
      signer,
      body: kbotBody,
      reqId,
      cookieHeader,
      signal: AbortSignal.timeout(timeout),
    })
    if (res.status === 401 || res.status === 403) {
      const text = await res.text().catch(() => "")
      if (/EX01[0-9]|登录|sign/i.test(text)) {
        // The WSG values went stale mid-flight; re-harvest once and retry.
        const fresh = await harvestWsg({ profileDir: nativeProfile }).catch(() => null)
        if (fresh) {
          saveWsgTo(session.accountId, fresh)
          res = await chatRequest({
            wsg: fresh,
            signer,
            body: kbotBody,
            reqId,
            cookieHeader,
            signal: AbortSignal.timeout(timeout),
          })
        }
      }
    }
  } catch (e) {
    const msg = String(e?.message ?? e)
    const expired = e?.signIn || /登录|login|401|403|签名/i.test(msg)
    return new Response(JSON.stringify(errorJson(msg)), {
      status: expired ? 401 : 502,
      headers: { "content-type": "application/json" },
    })
  }

  // Track the Kbot session so later turns send only the newest message.
  if (existing) existing.turns += 1
  else chatSessions.set(key, { kbotSessionId: sessionId, topicId, turns: 1 })

  const id = `chatcmpl-${requestId}`
  let emitted = ""
  let lastError = null

  if (!stream) {
    let content = ""
    try {
      for await (const frame of parseSse(res)) {
        const d = deltaFromSnapshot(emitted, frame.content)
        if (d.delta) emitted = d.full
        if (frame.status === "complete" || frame.status === "finish") break
      }
      content = emitted
    } catch (e) {
      lastError = String(e?.message ?? e)
    }
    const cardErr = loginCardError(content)
    if (cardErr) lastError = cardErr
    if (lastError) {
      return new Response(JSON.stringify(errorJson(lastError)), {
        status: 502,
        headers: { "content-type": "application/json" },
      })
    }
    return new Response(JSON.stringify(completionJson({ id, model, content })), {
      headers: { "content-type": "application/json" },
    })
  }

  const encoder = new TextEncoder()
  let cancelled = false
  let sseIterator = null
  let sseReader = null
  const responseStream = new ReadableStream({
    async start(controller) {
      controller.enqueue(encoder.encode(sseChunk({ id, model, role: "assistant" })))
      sseIterator = parseSse(res, (reader) => { sseReader = reader })
      const deadline = started + timeout
      try {
        while (Date.now() < deadline && !cancelled) {
          const { value: frame, done: iterDone } = await sseIterator.next()
          if (iterDone || cancelled) break
          const d = deltaFromSnapshot(emitted, frame.content)
          if (d.delta) {
            emitted = d.full
            controller.enqueue(encoder.encode(sseChunk({ id, model, content: d.delta })))
          }
          const cardErr = loginCardError(emitted)
          if (cardErr) { lastError = cardErr; break }
          if (frame.status === "complete" || frame.status === "finish") break
        }
      } catch (e) {
        if (!cancelled) lastError = String(e?.message ?? e)
      }
      // The downstream may cancel while a frame is in flight; enqueueing on a
      // cancelled controller throws, so only finish a stream that is still read.
      if (!cancelled) {
        if (lastError) {
          controller.enqueue(encoder.encode(sseChunk({ id, model, content: `\n\n[Kbot 错误: ${lastError}]`, finishReason: "stop" })))
        } else {
          controller.enqueue(encoder.encode(sseChunk({ id, model, finishReason: "stop" })))
        }
        controller.enqueue(encoder.encode(sseDone()))
        try { controller.close() } catch { /* already closed */ }
      }
    },
    cancel() {
      cancelled = true
      // parseSse owns the body's reader, so res.body.cancel() would reject with
      // "ReadableStream is locked". Bun treats that rejection as fatal and takes
      // the whole plugin host down (killing every other in-flight request), so
      // cancel through the reader and let the iterator unwind instead.
      const reader = sseReader
      sseReader = null
      if (reader) {
        try { reader.cancel().catch(() => {}) } catch { /* already closed */ }
      }
      if (sseIterator) {
        try { Promise.resolve(sseIterator.return()).catch(() => {}) } catch { /* ignore */ }
      }
    },
  })

  return new Response(responseStream, {
    headers: {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache",
      connection: "keep-alive",
    },
  })
}

async function usageFor(auth) {
  try {
    const binding = bindingOf(auth)
    const nativeProfile = binding.profileDir || findNativeProfile(binding.uid)
    if (!nativeProfile) {
      return {
        plan: "夸克 Kbot",
        user: binding.name || binding.accountId,
        windows: [{ name: "剩余额度", balance: 0, unit: "", display: "缺少原生登录目录，请重新登录" }],
      }
    }

    // Real quota comes from Quark Settings → 个人中心 → 额度管理
    // (chrome://quark-settings), read through a short-lived headless Quark and
    // cached to avoid repeated browser launches while the card is open.
    let entry = quotaCache.get(binding.accountId)
    if (!entry || Date.now() - entry.at > QUOTA_TTL_MS) {
      const signer = signerFor({ accountId: binding.accountId, profileDir: nativeProfile })
      const st = await signer.readQuota().catch(() => null)
      entry = { at: Date.now(), st }
      quotaCache.set(binding.accountId, entry)
    }

    const quota = entry.st?.quota
    const plan = quota?.plan || "夸克 Kbot"
    const balance = typeof quota?.balance === "number" ? quota.balance : null
    const windows = []
    if (balance != null) {
      windows.push({ name: "可用额度", balance, unit: "", display: `${balance.toLocaleString("en-US")} 可用` })
    } else {
      windows.push({
        name: "可用额度",
        balance: 0,
        unit: "",
        display: entry.st ? "额度页未解析到余额" : "已登录（额度信息暂不可用）",
      })
    }
    for (const w of quota?.windows ?? []) {
      const pct = typeof w.remainingPct === "number" ? w.remainingPct : null
      windows.push({
        name: w.name,
        balance: pct ?? 0,
        unit: "%",
        display: pct == null ? (w.note || "—") : `剩余 ${pct}%${w.note ? ` · ${w.note}` : ""}`,
      })
    }

    return { plan, user: binding.name || binding.accountId, windows }
  } catch (e) {
    return { error: String(e?.message ?? e).slice(0, 300), windows: [] }
  }
}

export default async function quarkKbotPlugin() {
  return {
    // ------------------------------------------------------------ provider
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[PROVIDER_ID] ??= {
        name: PROVIDER_NAME,
        npm: "@ai-sdk/openai-compatible",
        api: KBOT_AGENT_API,
        models: FALLBACK_MODELS,
      }
      cfg.provider[PROVIDER_ID].models ??= FALLBACK_MODELS
    },

    // ------------------------------------------------------------ login
    auth: {
      provider: PROVIDER_ID,
      maxConcurrency: 2,
      methods: [
        {
          type: "api",
          keyless: true,
          label: "打开夸克浏览器登录（自动抓取）",
          placeholder: "插件会打开夸克窗口，扫码登录后自动完成",
          authorize: browserLogin,
        },
        {
          type: "api",
          keyless: true,
          label: "复用本机夸克浏览器登录（需先退出夸克）",
          placeholder: "读取本机已登录的夸克账号",
          async authorize() {
            return await reuseInstalledBrowser()
          },
        },
        {
          type: "api",
          label: "粘贴夸克 Cookie",
          placeholder: "__kuus=...; __uus=...; b-user-id=...",
          prompts: [{
            type: "password",
            key: "cookie",
            message: "粘贴夸克 Cookie（登录 kbot.quark.cn 后从开发者工具复制，需包含 __kuus 或 __uus）",
            placeholder: "__kuus=...; __uus=...; b-user-id=...",
            validate: (v) => (v && /(__kuus|__uus)=/.test(v)) ? undefined : "Cookie 里必须有 __kuus 或 __uus。",
          }],
          authorize: pasteCookieLogin,
        },
      ],

      async loader(getAuth) {
        return {
          baseURL: "https://kbot.quark.cn",
          apiKey: "quark-kbot",
          async fetch(input, init) {
            const auth = await getAuth()
            const binding = bindingOf(auth)
            const raw = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url
            const url = new URL(raw)
            if (!/\/chat\/completions$/.test(url.pathname)) {
              return new Response(JSON.stringify(errorJson("unsupported path")), {
                status: 404,
                headers: { "content-type": "application/json" },
              })
            }
            // A lightweight per-account shell for direct mode: cookies + ids.
            const session = { accountId: binding.accountId, binding }
            return await handleChat(session, init)
          },
        }
      },

      async usage(getAuth) {
        return await usageFor(await getAuth())
      },
    },

    // ------------------------------------------------------------ models
    provider: {
      id: PROVIDER_ID,
      async models(provider) {
        return provider?.models ?? FALLBACK_MODELS
      },
    },

    // ------------------------------------------------------------ session id
    "chat.headers": async (input, output) => {
      if (input?.model?.providerID === PROVIDER_ID && input?.sessionID) {
        output.headers["x-quark-session"] = input.sessionID
      }
    },

    commands: [
      {
        id: "quark-status",
        label: "夸克 Kbot 登录状态",
        description: "查看夸克 Kbot 的登录状态和当前模型",
        async run({ auth } = {}) {
          try {
            const binding = bindingOf(auth)
            const ok = await usageFor(auth)
            return { output: `夸克 Kbot：${ok.error ? "未就绪" : "已登录"}\n账号：${binding.name || binding.accountId}\n模式：直接 HTTP（按需签名）` }
          } catch (e) {
            return { output: `夸克 Kbot：未就绪\n${String(e?.message ?? e)}` }
          }
        },
      },
      {
        id: "quark-models",
        label: "夸克 Kbot 模型",
        description: "列出当前可用的 Kbot 模型",
        async run() {
          return { output: Object.entries(FALLBACK_MODELS).map(([id, m]) => `${id} — ${m.name}`).join("\n") }
        },
      },
    ],
  }
}

// Exported for tests / local debugging; not a plugin function because the
// entry module's default export is used.
export const _internal = {
  PROVIDER_ID,
  DEFAULT_MODEL,
  AGENT_MODEL,
  chatSessions,
  closeAllSigners,
  parseCookieHeader,
}
