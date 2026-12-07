// Direct HTTP client for Kbot, without keeping the Quark browser running.
//
// Discovery (see docs/kbot-protocol.md): the page signs each /api/v2/chat
// request with
//   - ucParams from chrome.publicParamsPrivate.ucParams (kps_wg, ut, mt, xs, ...)
//   - a JS sign: sign = WSG.sign("POST" + path + sortedQuery + md5(body), "quark")
//     where sortedQuery already contains timestamp/nonce/sign_type=2.
// The signed URL is replayable from plain Node for a while after the browser
// closes (verified: still 200 two minutes after the process was killed), but
// the WSG values rotate, so the plugin refreshes them by briefly starting a
// headless Quark when they are missing or stale.
//
// This module implements the request building and SSE parsing in pure Node;
// lib/signer.mjs supplies the WSG values.
import { createHash } from "node:crypto"

export const CHAT_HOST = "https://chat-quark2.qianwen.com"
export const CHAT_PATH = "/api/v2/chat"
export const SNAP_PATH = "/api/v1/chat/snap"
export const REQ_DETAIL_HOST = "https://chat-api-quark2.qianwen.com"
export const REQ_DETAIL_PATH = "/api/v1/session/req/detail"

export const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 QuarkPC/7.5.5.1078"

export function nonce11() {
  const chars = "0123456789abcdefghijklmnopqrstuvwxyz"
  return Array.from({ length: 11 }, () => chars[Math.floor(Math.random() * chars.length)]).join("")
}

/**
 * Build the signed query for a Kbot chat request.
 *
 * wsg holds the values from chrome.publicParamsPrivate.ucParams; signer is a
 * WsgSigner whose sign() calls the native
 * chrome.quarkWirelessSecurityGuardPrivate.sign. The page's signer (webpack
 * module 38304) computes:
 *   entries = query params (minus sign) + { timestamp, nonce, sign_type: 2 }
 *   text    = METHOD + path + sorted("k=v" join "&") + md5hex(body)
 *   sign    = native.sign(text, "quark")
 * CRITICAL: the k=v pairs use the RAW percent-encoded values (a '+' in a
 * base64 value is '%2B'), not the decoded ones — signing decoded values
 * produces a different sign and the server rejects it with 406.
 */
export async function buildChatQuery({ wsg, signer, method = "POST", path = CHAT_PATH, body = "", extra = {} }) {
  const params = {
    kps_wg: wsg.kps_wg ?? wsg.uc?.kp,
    vcode: wsg.vcode ?? String(Date.now()),
    sign_wg: wsg.sign_wg ?? wsg.uc?.xs,
    ut: wsg.ut ?? wsg.uc?.ut,
    bi: wsg.uc?.bi,
    fr: wsg.uc?.fr,
    kp: wsg.uc?.kp,
    mt: wsg.uc?.mt,
    pf: wsg.uc?.pf,
    pr: wsg.uc?.pr ?? "ucpro",
    ve: wsg.uc?.ve,
    xs: wsg.uc?.xs,
    biz_id: "ai_chat_v2",
    fe_version: "1.0.0",
    ...extra,
  }
  const timestamp = String(Date.now())
  const nonce = nonce11()
  const signEntries = { ...params, timestamp, nonce, sign_type: "2" }
  // Build k=v with raw percent-encoded values. URLSearchParams.entries()
  // DECODES, so take the pairs from toString().split('&') instead — that is
  // exactly what the page's signer does with its URLSearchParams.
  const encoded = new URLSearchParams()
  for (const [k, v] of Object.entries(signEntries)) {
    if (v === undefined || v === null || v === "") continue
    encoded.append(k, String(v))
  }
  const sorted = encoded.toString()
    .split("&")
    .filter(Boolean)
    .sort()
    .join("&")
  const bodyHash = createHash("md5").update(body).digest("hex")
  const text = `${method.toUpperCase()}${path}${sorted}${bodyHash}`
  const sign = await signer.sign(text, "quark")
  // Rebuild the final query from the same URLSearchParams so the wire format
  // and the signed text cannot drift apart.
  const q = new URLSearchParams()
  for (const [k, v] of encoded.entries()) q.set(k, v)
  q.set("sign", sign)
  return q
}

export function chatBody({ reqId, sessionId, topicId, model, messages, enableSearch = false, deepSearch = "0" }) {
  return JSON.stringify({
    req_id: reqId,
    parent_req_id: "0",
    messages,
    scene: "chat",
    sub_scene: "",
    scene_param: "first_turn",
    session_id: sessionId,
    biz_id: "ai_chat_v2",
    topic_id: topicId,
    model,
    from: "default",
    protocol_version: "v2",
    messages_merge: false,
    chat_client: "h5",
    deep_search: deepSearch,
    enable_search: !!enableSearch,
    is_nu: "0",
    bucket: {},
  })
}

/**
 * Body for one /api/v1/chat/snap poll. The page sends the full task body plus a
 * monotonically increasing snap_index; the server answers with an SSE snapshot
 * of the task so far (intent, workflow progress, and the final answer card).
 */
export function agentSnapBody({ reqId, sessionId, topicId, model, prompt, snapIndex }) {
  const body = JSON.parse(chatBody({
    reqId,
    sessionId,
    topicId,
    model,
    messages: [{ mime_type: "text/plain", content: prompt, meta_data: {}, status: "complete" }],
  }))
  body.snap_index = snapIndex
  return JSON.stringify(body)
}

const COMMON_HEADERS = {
  "User-Agent": UA,
  "Origin": "https://kbot.quark.cn",
  "Referer": "https://kbot.quark.cn/",
  "Accept": "application/json, text/event-stream, text/plain, */*",
  "Content-Type": "application/json",
  "sec-ch-ua-platform": '"Windows"',
  "sec-ch-ua": '"Not(A:Brand";v="8", "Chromium";v="144"',
  "sec-ch-ua-mobile": "?0",
  "x-wpk-rel": "49999.49999.600019---b0ad6ada",
  "x-wpk-bid": "qianwen-quark",
  "prod_id": "tongyi-quark",
}

function requestHeaders(reqId, cookieHeader, traceId) {
  return {
    ...COMMON_HEADERS,
    ...(traceId ? { "x-wpk-traceid": traceId } : {}),
    ...(reqId ? {
      "x-wpk-reqid": reqId,
      "x-chat-id": reqId,
      "x-chat-biz": JSON.stringify({ chatId: reqId, agentId: "", enableWebp: "", runtimeEnabled: true, debugEnabled: false }),
    } : {}),
    ...(cookieHeader ? { Cookie: cookieHeader } : {}),
  }
}

/** Signed GET of the final task result (fallback when snap frames lack the answer). */
export async function reqDetail({ wsg, signer, sessionId, reqId, cookieHeader, signal }) {
  const q = await buildChatQuery({
    wsg, signer, method: "GET", path: REQ_DETAIL_PATH, body: "",
    extra: { session_id: sessionId, req_id: reqId, biz_id: "ai_chat_v2" },
  })
  return await fetch(`${REQ_DETAIL_HOST}${REQ_DETAIL_PATH}?${q}`, {
    method: "GET",
    headers: requestHeaders(reqId, cookieHeader, cryptoRandomHex(16)),
    signal,
  })
}

/**
 * Parse an SSE stream of Kbot frames into text deltas.
 *
 * `onReader` receives the body reader as soon as it is acquired. A caller that
 * has to stop early must cancel through that reader (res.body.cancel() rejects
 * with "ReadableStream is locked" once the reader exists).
 */
export async function* parseSse(res, onReader) {
  if (!res.ok) {
    const text = await res.text().catch(() => "")
    throw Object.assign(new Error(`Kbot HTTP ${res.status}: ${text.slice(0, 300)}`), { status: res.status })
  }
  const reader = res.body.getReader()
  try { onReader?.(reader) } catch { /* diagnostics only */ }
  const decoder = new TextDecoder()
  let buffer = ""
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      const lines = buffer.split("\n")
      buffer = lines.pop() ?? ""
      for (const line of lines) {
        if (!line.startsWith("data:")) continue
        const data = line.slice(5)
        if (!data || data === "[DONE]") continue
        let frame
        try { frame = JSON.parse(data) } catch { continue }
        if (frame.code && frame.code !== 0) {
          throw Object.assign(new Error(`Kbot ${frame.code}: ${frame.msg ?? frame.message ?? ""}`), { code: frame.code })
        }
        const messages = frame?.data?.messages ?? []
        for (const m of messages) {
          const mime = String(m?.mime_type ?? "")
          if (!/^multi_load\//.test(mime)) continue
          if (typeof m.content === "string" && m.content) yield { content: m.content, status: m.status }
        }
        if (frame?.error_code && frame.error_code !== 0) {
          throw Object.assign(new Error(`Kbot error ${frame.error_code}: ${frame.error_msg ?? ""}`), { code: frame.error_code })
        }
      }
    }
  } finally {
    // A consumer that returned early leaves the upstream connection unread;
    // cancel it here so the socket does not stay open until the timeout.
    try { reader.cancel().catch(() => {}) } catch { /* already released */ }
  }
}

/** POST a signed chat request and stream frames. */
export async function chatRequest({ wsg, signer, body, cookieHeader, signal, path = CHAT_PATH, host = CHAT_HOST, reqId }) {
  const q = await buildChatQuery({ wsg, signer, body, path })
  const traceId = cryptoRandomHex(16)
  return await fetch(`${host}${path}?${q}`, {
    method: "POST",
    headers: {
      "User-Agent": UA,
      "Origin": "https://kbot.quark.cn",
      "Referer": "https://kbot.quark.cn/",
      "Accept": "application/json, text/event-stream, text/plain, */*",
      "Content-Type": "application/json",
      "sec-ch-ua-platform": '"Windows"',
      "sec-ch-ua": '"Not(A:Brand";v="8", "Chromium";v="144"',
      "sec-ch-ua-mobile": "?0",
      ...(reqId ? {
        "x-wpk-reqid": reqId,
        "x-chat-id": reqId,
        "x-chat-biz": JSON.stringify({ chatId: reqId, agentId: "", enableWebp: "", runtimeEnabled: true, debugEnabled: false }),
      } : {}),
      "x-wpk-rel": "49999.49999.600019---b0ad6ada",
      "x-wpk-traceid": traceId,
      "x-wpk-bid": "qianwen-quark",
      "prod_id": "tongyi-quark",
      ...(cookieHeader ? { Cookie: cookieHeader } : {}),
    },
    body,
    signal,
  })
}

function cryptoRandomHex(n) {
  const bytes = new Uint8Array(n)
  crypto.getRandomValues(bytes)
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")
}
