import path from "node:path"
import os from "node:os"

// Static facts about Quark Kbot that are safe to ship.
//
// The live protocol (endpoints, auth headers, SSE event names) is captured
// from the browser and lives in lib/kbot-api.mjs. Everything here is either
// read from Quark's local CMS config or is a conservative fallback used when
// the account's live model list cannot be fetched.

export const PROVIDER_ID = "quark"
export const PROVIDER_NAME = "夸克 Kbot"

export const KBOT_WEB = "https://kbot.quark.cn"
export const KBOT_WORK = `${KBOT_WEB}/work`
export const KBOT_AGENT_API = "https://browser-agent-api.quark.cn"
export const KBOT_WORKSPACE = "https://workspace-res.quark.cn"

// The login page. kbot.quark.cn routes an unauthenticated visitor through
// Quark's passport; opening /work is enough for the user to sign in and end
// up back in Kbot.
export const LOGIN_URL = KBOT_WORK

export const DEFAULT_MODEL = "qwen3.8-flash"
export const AGENT_MODEL = "kbot-agent"

// Kbot's own model list, from Quark's cms_config (fallbackModels). The live
// list is preferred; this is what Magpie shows before the first sign-in and
// what it keeps if listing fails.
export const FALLBACK_MODELS = {
  "qwen3.8-flash": {
    name: "Qwen3.8-Flash",
    limit: { context: 1_000_000, output: 128_000 },
    reasoning: true,
    attachment: true,
    tool_call: false,
    modalities: { input: ["text", "image"], output: ["text"] },
    cost: { input: 0, output: 0 },
  },
  "qwen3.8-max": {
    name: "Qwen3.8-Max",
    limit: { context: 1_000_000, output: 128_000 },
    reasoning: true,
    attachment: true,
    tool_call: false,
    modalities: { input: ["text", "image"], output: ["text"] },
    cost: { input: 0, output: 0 },
  },
  "deepseek-v4-pro": {
    name: "DeepSeek-V4-Pro",
    limit: { context: 1_000_000, output: 384_000 },
    reasoning: true,
    attachment: false,
    tool_call: false,
    modalities: { input: ["text"], output: ["text"] },
    cost: { input: 0, output: 0 },
  },
  "deepseek-v4.1-flash-1017": {
    name: "DeepSeek-V4.1-Flash",
    limit: { context: 1_000_000, output: 128_000 },
    reasoning: true,
    attachment: false,
    tool_call: false,
    modalities: { input: ["text"], output: ["text"] },
    cost: { input: 0, output: 0 },
  },
  "glm-5.3": {
    name: "GLM-5.3",
    limit: { context: 1_000_000, output: 131_000 },
    reasoning: true,
    attachment: true,
    tool_call: false,
    modalities: { input: ["text", "image"], output: ["text"] },
    cost: { input: 0, output: 0 },
  },
  "kimi-k2.7-code": {
    name: "Kimi-K2.7-Code",
    limit: { context: 256_000, output: 96_000 },
    reasoning: true,
    attachment: false,
    tool_call: false,
    modalities: { input: ["text"], output: ["text"] },
    cost: { input: 0, output: 0 },
  },
  "MiniMax-M2.5": {
    name: "MiniMax-M2.5",
    limit: { context: 204_800, output: 32_000 },
    reasoning: true,
    attachment: false,
    tool_call: false,
    modalities: { input: ["text"], output: ["text"] },
    cost: { input: 0, output: 0 },
  },
  [AGENT_MODEL]: {
    name: "Kbot Agent",
    limit: { context: 256_000, output: 32_000 },
    reasoning: false,
    attachment: false,
    tool_call: false,
    modalities: { input: ["text"], output: ["text"] },
    cost: { input: 0, output: 0 },
  },
}

// The API id the agent task actually runs on.
export const AGENT_API_MODEL = "qwen3p8-27b-browser-agent"

// Where this plugin keeps its own login profiles and cached signing values.
// Windows used %LOCALAPPDATA%; elsewhere a temp dir meant the native login was
// lost on the next reboot, so give macOS/Linux a stable per-user location.
export function profileBaseDir(env = process.env, platform = process.platform) {
  const home = env.HOME || os.homedir()
  if (platform === "win32") {
    return env.LOCALAPPDATA
      ? path.win32.join(env.LOCALAPPDATA, "magpie-quark-kbot")
      : path.join(os.tmpdir(), "magpie-quark-kbot")
  }
  if (platform === "darwin") {
    return path.join(home, "Library", "Application Support", "magpie-quark-kbot")
  }
  return path.join(env.XDG_CONFIG_HOME || path.join(home, ".config"), "magpie-quark-kbot")
}

// Quark's Chromium profile, used by the "reuse the installed browser" login.
export function quarkUserDataDir(env = process.env, platform = process.platform) {
  const home = env.HOME || os.homedir()
  if (platform === "win32") {
    const local = env.LOCALAPPDATA || ""
    return local ? path.win32.join(local, "Quark", "User Data") : ""
  }
  if (platform === "darwin") {
    return path.join(home, "Library", "Application Support", "Quark")
  }
  return path.join(env.XDG_CONFIG_HOME || path.join(home, ".config"), "quark")
}
