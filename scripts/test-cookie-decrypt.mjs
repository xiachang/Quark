// Checks both cookie formats without a browser or a real keychain: ciphertext
// is built here with the same parameters Chromium uses, then decrypted back.
// Run with: node scripts/test-cookie-decrypt.mjs
import assert from "node:assert/strict"
import { createCipheriv, createHash, pbkdf2Sync, randomBytes } from "node:crypto"
import { AppBoundEncryption, decryptCookieValue } from "../lib/cookies.mjs"

const HOST = ".quark.cn"
const VALUE = "kbot-session-value-0123456789"
const hash = createHash("sha256").update(HOST).digest()

// ── macOS: AES-128-CBC, key = PBKDF2(safe-storage password, "saltysalt", 1003)
const macKey = pbkdf2Sync("quark-safe-storage-password", "saltysalt", 1003, 16, "sha1")
const macIv = Buffer.alloc(16, 0x20)

function macEncrypt(plain) {
  const c = createCipheriv("aes-128-cbc", macKey, macIv)
  return Buffer.concat([Buffer.from("v10", "utf8"), c.update(plain), c.final()])
}

// Newer builds prefix SHA256(host_key); the host is dropped again on decrypt.
assert.equal(
  decryptCookieValue(macEncrypt(Buffer.concat([hash, Buffer.from(VALUE)])), macKey, { platform: "darwin", hostKey: HOST }),
  VALUE,
)

// Older builds store the value alone.
assert.equal(
  decryptCookieValue(macEncrypt(Buffer.from(VALUE)), macKey, { platform: "darwin", hostKey: HOST }),
  VALUE,
)

// A long value whose first 32 bytes are readable text must not be trimmed:
// the length alone is not proof of a host digest.
const longValue = "a".repeat(80)
assert.equal(
  decryptCookieValue(macEncrypt(Buffer.from(longValue)), macKey, { platform: "darwin", hostKey: HOST }),
  longValue,
)

// A digest for another host is still dropped: it is not text, which is the
// test used when the host spelling does not match.
assert.equal(
  decryptCookieValue(
    macEncrypt(Buffer.concat([hash, Buffer.from(VALUE)])),
    macKey,
    { platform: "darwin", hostKey: ".example.com" },
  ),
  VALUE,
)

// Wrong key: no throw, no garbage cookie.
assert.equal(decryptCookieValue(macEncrypt(Buffer.from(VALUE)), randomBytes(16), { platform: "darwin" }), null)

// ── Windows: AES-256-GCM, nonce + ciphertext + tag after the v10 prefix
const winKey = randomBytes(32)

function winEncrypt(plain) {
  const nonce = randomBytes(12)
  const c = createCipheriv("aes-256-gcm", winKey, nonce)
  const body = Buffer.concat([c.update(plain), c.final()])
  return Buffer.concat([Buffer.from("v10", "utf8"), nonce, body, c.getAuthTag()])
}

assert.equal(
  decryptCookieValue(winEncrypt(Buffer.concat([hash, Buffer.from(VALUE)])), winKey, { platform: "win32", hostKey: HOST }),
  VALUE,
)
assert.equal(
  decryptCookieValue(winEncrypt(Buffer.from(VALUE)), winKey, { platform: "win32", hostKey: HOST }),
  VALUE,
)

// ── Shared rules
assert.equal(decryptCookieValue(Buffer.from("plain-value"), macKey), "plain-value")
assert.throws(() => decryptCookieValue(Buffer.from("v20opaque"), macKey), AppBoundEncryption)

console.log("cookie decrypt tests passed")
