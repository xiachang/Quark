// Checks the platform candidate lists without needing installed browsers.
// Run with: node scripts/test-browser-paths.mjs
import assert from "node:assert/strict"
import path from "node:path"
import { browserCandidates } from "../lib/quark.mjs"
import { profileBaseDir, quarkUserDataDir } from "../lib/config.mjs"

const env = { HOME: "/tmp/quark-test-home" }

const quarkMac = browserCandidates("quark", env, "darwin")
assert.ok(quarkMac.includes("/Applications/Quark.app/Contents/MacOS/Quark"))
assert.ok(quarkMac.includes(path.join(env.HOME, "Applications", "Quark.app", "Contents", "MacOS", "Quark")))

const edgeMac = browserCandidates("edge", env, "darwin")
assert.ok(edgeMac.includes("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"))

const chromeMac = browserCandidates("chrome", env, "darwin")
assert.ok(chromeMac.includes("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))

assert.equal(
  quarkUserDataDir(env, "darwin"),
  path.join(env.HOME, "Library", "Application Support", "Quark"),
)
assert.equal(
  profileBaseDir(env, "darwin"),
  path.join(env.HOME, "Library", "Application Support", "magpie-quark-kbot"),
)

// An explicit path always wins, on every platform.
assert.equal(
  browserCandidates("quark", { ...env, QUARK_PATH: "/custom/Quark" }, "darwin")[0],
  "/custom/Quark",
)

console.log("browser path tests passed")
