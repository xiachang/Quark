#!/usr/bin/env node
// Magpie only accepts an https URL or a data: URI for provider icons, so the
// real Quark browser icon is embedded in package.json instead of referenced.
// Re-run this after replacing assets/quark-icon.png.
import fs from "node:fs"

const pkgPath = new URL("../package.json", import.meta.url)
const iconPath = new URL("../assets/quark-icon.png", import.meta.url)

const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"))
const base64 = fs.readFileSync(iconPath).toString("base64")
pkg.magpie ??= {}
pkg.magpie.icon = `data:image/png;base64,${base64}`
fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`)
console.log(`magpie.icon embedded (${base64.length} base64 chars)`)
