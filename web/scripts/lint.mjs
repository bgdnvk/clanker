#!/usr/bin/env node
// Zero-dependency source hygiene gate. TypeScript strictness is checked by
// `tsc --noEmit`; this script catches patterns that type checking accepts but
// reviews reject: unchecked suppressions, debug logging and blocking dialogs.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const roots = [join(root, "src"), join(root, "e2e")];
const rules = [
  { name: "ts-ignore", re: /@ts-ignore\b/g, message: "do not suppress type errors with @ts-ignore" },
  { name: "ts-expect-error", re: /@ts-expect-error\b/g, message: "do not suppress type errors with @ts-expect-error" },
  { name: "debugger", re: /\bdebugger\s*;/g, message: "remove debugger statements" },
  { name: "console-log", re: /\bconsole\.log\s*\(/g, message: "remove console.log from production code" },
  { name: "window-confirm", re: /\bwindow\.confirm\s*\(/g, message: "use the accessible ConfirmDialog instead of window.confirm" },
  { name: "window-alert", re: /\bwindow\.alert\s*\(/g, message: "use inline UI feedback instead of window.alert" },
];

function walk(dir) {
  let out = [];
  for (const entry of readdirSync(dir)) {
    if (entry === "node_modules" || entry.startsWith(".")) continue;
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out = out.concat(walk(full));
    else if (/\.(ts|tsx|js|jsx)$/.test(entry)) out.push(full);
  }
  return out;
}

const failures = [];
for (const dir of roots) {
  for (const file of walk(dir)) {
    const text = readFileSync(file, "utf8");
    const isE2E = file.includes(`${join(root, "e2e")}`);
    for (const rule of rules) {
      if (isE2E && rule.name === "console-log") continue;
      let m;
      rule.re.lastIndex = 0;
      while ((m = rule.re.exec(text))) {
        const line = text.slice(0, m.index).split("\n").length;
        failures.push(`${relative(root, file)}:${line}: ${rule.message}`);
      }
    }
  }
}
if (failures.length > 0) {
  console.error(failures.join("\n"));
  process.exit(1);
}
console.log("web lint checks passed");
