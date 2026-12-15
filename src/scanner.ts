import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep, extname } from "node:path";
import { RULES, SEVERITY_ORDER, type Rule, type Severity } from "./rules.js";

export interface Finding {
  rule: string;
  description: string;
  severity: Severity;
  file: string;
  line: number;
  column: number;
  snippet: string;
}

const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".next", ".turbo", "out",
]);
const SCAN_EXT = new Set([".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"]);
const MAX_BYTES = 2_000_000;

export interface ScanOptions {
  rules?: Rule[];
  minSeverity?: Severity;
}

function walk(root: string): string[] {
  const out: string[] = [];
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(full);
      } else if (SCAN_EXT.has(extname(e.name))) {
        out.push(full);
      }
    }
  }
  return out;
}

export function scanFile(path: string, display: string, rules: Rule[]): Finding[] {
  const findings: Finding[] = [];
  let text: string;
  try {
    if (statSync(path).size > MAX_BYTES) return findings;
    text = readFileSync(path, "utf8");
  } catch {
    return findings;
  }
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (line.includes("codesentry-ignore")) return;
    for (const rule of rules) {
      const m = rule.pattern.exec(line);
      if (!m) continue;
      if (rule.unless && rule.unless.test(line)) continue;
      findings.push({
        rule: rule.id,
        description: rule.description,
        severity: rule.severity,
        file: display,
        line: i + 1,
        column: (m.index ?? 0) + 1,
        snippet: line.trim().slice(0, 160),
      });
    }
  });
  return findings;
}

export function scan(target: string, opts: ScanOptions = {}): Finding[] {
  const rules = opts.rules ?? RULES;
  const min = opts.minSeverity ? SEVERITY_ORDER[opts.minSeverity] : Infinity;

  let files: string[];
  let base = target;
  try {
    base = statSync(target).isDirectory() ? target : ".";
    files = statSync(target).isDirectory() ? walk(target) : [target];
  } catch {
    return [];
  }

  const findings: Finding[] = [];
  for (const f of files) {
    const display = base === target ? relative(target, f).split(sep).join("/") : f;
    findings.push(...scanFile(f, display || f, rules));
  }
  const filtered =
    min === Infinity ? findings : findings.filter((f) => SEVERITY_ORDER[f.severity] <= min);
  return filtered.sort(
    (a, b) =>
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );
}
