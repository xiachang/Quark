// Reading the installed Quark browser's cookies without launching it.
//
// This is the "reuse the browser I am already signed in to" login. Quark
// keeps its Chromium profile under %LOCALAPPDATA%\Quark\User Data on Windows
// and ~/Library/Application Support/Quark on macOS; the Cookies SQLite
// database is locked while Quark runs, so a direct copy is attempted and the
// caller is told to close Quark when that fails.
//
// The two platforms encrypt differently, and so the key comes from a
// different place:
//
// - Windows: the key is DPAPI-protected (Local State -> os_crypt
//   .encrypted_key); v10/v11 values are AES-256-GCM.
// - macOS: the key is Chromium's "Safe Storage" password in the login
//   keychain; v10/v11 values are AES-128-CBC with a fixed IV of 16 spaces.
//
// Chrome 127+ can use app-bound encryption (v20); Quark may or may not. A
// v20 value cannot be opened with either key, so it raises
// AppBoundEncryption and the login flow falls back to a debug browser.
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs"
import { execFileSync } from "node:child_process"
import { createDecipheriv, createHash, pbkdf2Sync } from "node:crypto"
import path from "node:path"
import os from "node:os"
import { quarkUserDataDir } from "./config.mjs"

export class ProfileLocked extends Error {
  constructor(message = "夸克浏览器正在运行，无法读取登录数据。请先完全退出夸克浏览器后重试。") {
    super(message)
    this.code = "PROFILE_LOCKED"
  }
}

export class AppBoundEncryption extends Error {
  constructor() {
    super("夸克使用了应用绑定加密（v20），无法直接读取 Cookie。将改用浏览器窗口登录。")
    this.code = "APP_BOUND"
  }
}

/**
 * The keychain refused to hand over Quark's Safe Storage password. That is a
 * user decision, not a missing cookie: the system shows a permission sheet the
 * first time a program asks, and "Deny" is remembered too.
 */
export class KeychainDenied extends Error {
  constructor(detail = "") {
    super("无法从系统钥匙串读取夸克的 Cookie 密钥。请在弹出的授权框里点「允许」（勾选「始终允许」可只问一次）后重试，或在夸克里登录一次让系统写入该条目；也可以改用「打开夸克浏览器登录」。")
    this.code = "KEYCHAIN_DENIED"
    this.detail = detail
  }
}

// The keychain entry Chromium creates on macOS: service "<Product> Safe
// Storage", account "<Product>". Quark may rename it, so more than one
// spelling is tried rather than guessing once and failing.
const MAC_SAFE_STORAGE_SERVICES = ["Quark Safe Storage", "Quark Browser Safe Storage"]

// Reading the keychain costs a permission sheet, so the derived key is reused
// for the life of the process instead of asking again per cookie row.
let macKeyCache = null

function macSafeStoragePassword() {
  const tried = []
  for (const service of MAC_SAFE_STORAGE_SERVICES) {
    try {
      const password = execFileSync("/usr/bin/security", ["find-generic-password", "-w", "-s", service], {
        encoding: "utf8",
        timeout: 20_000,
        stdio: ["ignore", "pipe", "pipe"],
      }).trim()
      if (password) return password
      tried.push(`${service}: 空密码`)
    } catch (e) {
      const why = String(e?.stderr || e?.message || e).trim().split("\n")[0]
      tried.push(`${service}: ${why.slice(0, 120)}`)
    }
  }
  throw new KeychainDenied(tried.join("；"))
}

// Chromium derives the macOS AES key from that password: PBKDF2-HMAC-SHA1,
// "saltysalt" as the salt, 1003 rounds, 16 bytes.
function macSafeStorageKey() {
  if (macKeyCache) return macKeyCache
  macKeyCache = pbkdf2Sync(macSafeStoragePassword(), "saltysalt", 1003, 16, "sha1")
  return macKeyCache
}

function tempDir() {
  const dir = path.join(os.tmpdir(), "magpie-quark-kbot-cookies")
  mkdirSync(dir, { recursive: true })
  return dir
}

function copyMaybeLocked(src, dst) {
  try {
    copyFileSync(src, dst)
    return
  } catch { /* locked */ }
  if (process.platform === "win32") {
    try {
      execFileSync("powershell", ["-NoProfile", "-Command", `Copy-Item '${src.replace(/'/g, "''")}' '${dst.replace(/'/g, "''")}' -Force`], {
        encoding: "utf8", timeout: 6000, windowsHide: true,
      })
      return
    } catch { /* still locked */ }
  }
  throw new ProfileLocked()
}

function getAesKey(userDataDir) {
  if (process.platform === "darwin") {
    // The key is in the keychain, not in Local State. Local State is still
    // read first so a missing or too-old profile is reported as such.
    const localStatePath = path.join(userDataDir, "Local State")
    if (!existsSync(localStatePath)) {
      throw new Error(`没有找到夸克浏览器的 Local State：${localStatePath}`)
    }
    return macSafeStorageKey()
  }
  const localStatePath = path.join(userDataDir, "Local State")
  if (!existsSync(localStatePath)) {
    throw new Error(`没有找到夸克浏览器的 Local State：${localStatePath}`)
  }
  const localState = JSON.parse(readFileSync(localStatePath, "utf8"))
  const encrypted = localState?.os_crypt?.encrypted_key
  if (!encrypted) {
    if (localState?.os_crypt?.app_bound_encrypted_key) throw new AppBoundEncryption()
    throw new Error("夸克浏览器的 Cookie 密钥缺失，请先在夸克中登录一次")
  }
  const raw = Buffer.from(encrypted, "base64")
  if (raw.slice(0, 5).toString("utf8") !== "DPAPI") {
    throw new Error("夸克浏览器 Cookie 密钥格式异常（不是 DPAPI）")
  }
  const b64 = raw.slice(5).toString("base64")
  const script = `Add-Type -AssemblyName System.Security
$bytes = [System.Convert]::FromBase64String('${b64}')
$decrypted = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[System.Convert]::ToBase64String($decrypted)`
  const tmp = path.join(tempDir(), `dpapi-${process.pid}.ps1`)
  writeFileSync(tmp, script, "utf8")
  try {
    const out = execFileSync("powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", tmp], {
      encoding: "utf8", timeout: 10000, windowsHide: true,
    }).trim()
    return Buffer.from(out, "base64")
  } finally {
    try { rmSync(tmp, { force: true }) } catch { /* ignore */ }
  }
}

// CBC mode pads with PKCS#7; a value decrypted without automatic padding keeps
// the pad bytes, so drop them by the same rule.
function stripPkcs7(buf) {
  if (!buf.length) return buf
  const pad = buf[buf.length - 1]
  if (pad < 1 || pad > 16 || buf.length < pad) return buf
  for (let i = buf.length - pad; i < buf.length; i++) if (buf[i] !== pad) return buf
  return buf.subarray(0, buf.length - pad)
}

function decryptAes128Cbc(body, key) {
  const iv = Buffer.alloc(16, 0x20)
  try {
    const d = createDecipheriv("aes-128-cbc", key, iv)
    return Buffer.concat([d.update(body), d.final()])
  } catch { /* padding handled by the caller */ }
  try {
    const d = createDecipheriv("aes-128-cbc", key, iv)
    d.setAutoPadding(false)
    return stripPkcs7(Buffer.concat([d.update(body), d.final()]))
  } catch {
    return null
  }
}

function decryptAes256Gcm(val, key) {
  if (val.length < 31) return null
  const nonce = val.slice(3, 15)
  const tag = val.slice(val.length - 16)
  const ciphertext = val.slice(15, val.length - 16)
  const d = createDecipheriv("aes-256-gcm", key, nonce)
  d.setAuthTag(tag)
  return Buffer.concat([d.update(ciphertext), d.final()])
}

function looksLikeText(buf) {
  for (const b of buf) if (b !== 0x09 && (b < 0x20 || b > 0x7e)) return false
  return true
}

// CBC has no authentication tag, so a wrong key (or a stale keychain entry)
// decrypts to random bytes instead of failing. Random bytes are almost never
// valid UTF-8, so that is the test that catches it.
function decodeUtf8(buf) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buf)
  } catch {
    return null
  }
}

// Newer Chromium builds prepend SHA256(host_key) to the plaintext, on Windows
// and on macOS. Drop it when it is there — but never guess by length alone,
// or a long cookie value loses its first 32 bytes.
function stripHostHash(plain, hostKey) {
  if (plain.length <= 32) return plain
  if (hostKey) {
    const digest = createHash("sha256").update(hostKey).digest()
    if (plain.subarray(0, 32).equals(digest)) return plain.subarray(32)
  }
  if (!looksLikeText(plain.subarray(0, 32))) return plain.subarray(32)
  return plain
}

/**
 * Decrypt one cookie's encrypted_value. Exported with an explicit platform so
 * the two formats can be tested on either OS without a browser.
 */
export function decryptCookieValue(encrypted, key, { platform = process.platform, hostKey = "" } = {}) {
  const val = Buffer.from(encrypted)
  if (val.length < 3) return null
  const prefix = val.slice(0, 3).toString("utf8")
  if (prefix === "v20") throw new AppBoundEncryption()
  if (prefix !== "v10" && prefix !== "v11") return val.toString("utf8")
  const plain = platform === "darwin"
    ? decryptAes128Cbc(val.slice(3), key)
    : decryptAes256Gcm(val, key)
  if (plain == null) return null
  const bare = stripHostHash(plain, hostKey)
  if (platform === "darwin") return decodeUtf8(bare)
  return bare.toString("utf8")
}

// ── Minimal SQLite leaf-page reader ───────────────────────────────────────
// The Cookies database is a normal SQLite file. We only need the rows of one
// table and do not want a native dependency in the plugin host.

function varint(buf, offset) {
  let value = 0
  for (let i = 0; i < 9; i++) {
    const byte = buf[offset + i]
    if (i < 8) {
      value = (value << 7) | (byte & 0x7f)
      if ((byte & 0x80) === 0) return { value, bytes: i + 1 }
    } else {
      value = (value << 8) | byte
      return { value, bytes: 9 }
    }
  }
  return { value, bytes: 9 }
}

function parseCell(buf, cellOffset) {
  const payload = varint(buf, cellOffset)
  let offset = cellOffset + payload.bytes
  const rowid = varint(buf, offset)
  offset += rowid.bytes
  const headerStart = offset
  const headerLen = varint(buf, offset)
  offset += headerLen.bytes
  const types = []
  while (offset < headerStart + headerLen.value) {
    const t = varint(buf, offset)
    types.push(t.value)
    offset += t.bytes
  }
  let dataOffset = headerStart + headerLen.value
  const values = []
  for (const serial of types) {
    if (serial === 0) { values.push(null); continue }
    if (serial === 1) { values.push(buf.readInt8(dataOffset)); dataOffset += 1; continue }
    if (serial === 2) { values.push(buf.readInt16BE(dataOffset)); dataOffset += 2; continue }
    if (serial === 3) { values.push(buf.readIntBE(dataOffset, 3)); dataOffset += 3; continue }
    if (serial === 4) { values.push(buf.readInt32BE(dataOffset)); dataOffset += 4; continue }
    if (serial === 5 || serial === 6) { values.push(Number(buf.readBigInt64BE(dataOffset))); dataOffset += 8; continue }
    if (serial === 7) { values.push(buf.readDoubleBE(dataOffset)); dataOffset += 8; continue }
    if (serial === 8) { values.push(0); continue }
    if (serial === 9) { values.push(1); continue }
    if (serial >= 12 && serial % 2 === 0) {
      const len = (serial - 12) / 2
      values.push(buf.slice(dataOffset, dataOffset + len))
      dataOffset += len
      continue
    }
    if (serial >= 13 && serial % 2 === 1) {
      const len = (serial - 13) / 2
      values.push(buf.slice(dataOffset, dataOffset + len).toString("utf8"))
      dataOffset += len
      continue
    }
  }
  return values
}

function parseCookiesDb(buf) {
  const pageSize = buf.readUInt16BE(16)
  const rows = []
  for (let page = pageSize; page < buf.length; page += pageSize) {
    if (buf[page] !== 0x0d) continue
    const cells = buf.readUInt16BE(page + 3)
    const ptr = page + 8
    for (let i = 0; i < cells; i++) {
      try {
        const cell = page + buf.readUInt16BE(ptr + i * 2)
        const values = parseCell(buf, cell)
        // older/newer schemas keep the first columns stable:
        // creation_utc, host_key, top_frame_site_key, name, value,
        // encrypted_value, path, expires_utc, is_secure, is_httponly, ...
        if (typeof values[1] !== "string" || typeof values[3] !== "string") continue
        rows.push(values)
      } catch { /* skip a corrupt cell */ }
    }
  }
  return rows
}

export function quarkProfileDir(env = process.env) {
  const explicit = env.QUARK_USER_DATA_DIR || env.QUARK_PROFILE_DIR
  if (explicit) return explicit
  const base = quarkUserDataDir(env)
  return base
}

export function readQuarkCookies({
  userDataDir = quarkProfileDir(),
  profile = "Default",
  domains = [".quark.cn", "kbot.quark.cn", "qianwen.com", "quark.cn"],
} = {}) {
  const src = path.join(userDataDir, profile, "Network", "Cookies")
  if (!existsSync(src)) {
    const alt = path.join(userDataDir, profile, "Cookies")
    if (!existsSync(alt)) throw new Error(`没有找到夸克 Cookie 数据库：${src}。请先在夸克浏览器登录一次。`)
    return readFrom(alt, userDataDir, domains)
  }
  return readFrom(src, userDataDir, domains)
}

function readFrom(src, userDataDir, domains) {
  const tmp = tempDir()
  const dbCopy = path.join(tmp, `Cookies-${process.pid}-${Date.now()}.db`)
  try {
    copyMaybeLocked(src, dbCopy)
    const journal = `${src}-journal`
    if (existsSync(journal)) {
      try { copyMaybeLocked(journal, `${dbCopy}-journal`) } catch { /* not essential for a read-mostly db */ }
    }
    const rows = parseCookiesDb(readFileSync(dbCopy))
    // The keychain asks the user for permission once. Only fetch the key when
    // a row actually needs it, so a plaintext-only profile asks nothing.
    let aesKey = null
    const key = () => (aesKey ??= getAesKey(userDataDir))
    const cookies = []
    for (const v of rows) {
      const host = String(v[1] ?? "")
      if (!domains.some((d) => host === d || host.endsWith(d) || host.includes(d.replace(/^\./, "")))) continue
      const name = String(v[3] ?? "")
      if (!name) continue
      const plainValue = typeof v[4] === "string" ? v[4] : ""
      const enc = v[5]
      let value = plainValue
      if (!value && Buffer.isBuffer(enc) && enc.length) {
        try {
          value = decryptCookieValue(enc, key(), { hostKey: host }) ?? ""
        } catch (e) {
          if (e instanceof AppBoundEncryption || e instanceof KeychainDenied) throw e
          value = ""
        }
      }
      if (!value) continue
      cookies.push({
        hostKey: host,
        domain: host,
        name,
        value,
        path: typeof v[6] === "string" ? v[6] : "/",
        expires: Number(v[7]) > 0 ? Number(v[7]) / 1_000_000 - 11644473600 : -1,
        secure: !!v[8],
        httpOnly: !!v[9],
        sameSite: v[14] === 0 ? "None" : v[14] === 1 ? "Lax" : v[14] === 2 ? "Strict" : undefined,
      })
    }
    return cookies
  } finally {
    try { rmSync(dbCopy, { force: true }) } catch { /* ignore */ }
  }
}

/** Cookie header for a host, longest-domain-first. */
export function cookieHeader(cookies, host) {
  const picked = cookies.filter((c) => {
    const d = c.domain || c.hostKey || ""
    return host === d || host.endsWith(d) || (d.startsWith(".") && host.endsWith(d.slice(1)))
  })
  return picked.map((c) => `${c.name}=${c.value}`).join("; ")
}
