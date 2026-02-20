export type Severity = "critical" | "high" | "medium" | "low";

export interface Rule {
  id: string;
  description: string;
  severity: Severity;
  pattern: RegExp;
  /** optional: ignore a match if this also matches the line (e.g. a safe variant) */
  unless?: RegExp;
}

/**
 * Pattern-based rules for risky JavaScript/TypeScript. These are heuristics meant to
 * surface things worth a human look, not a proof of vulnerability.
 */
export const RULES: Rule[] = [
  {
    id: "eval-use",
    description: "Use of eval() executes arbitrary code",
    severity: "critical",
    pattern: /\beval\s*\(/,
  },
  {
    id: "function-ctor",
    description: "new Function(...) behaves like eval",
    severity: "high",
    pattern: /\bnew\s+Function\s*\(/,
  },
  {
    id: "child-process-concat",
    description: "exec() with string concatenation (command injection risk)",
    severity: "critical",
    pattern: /\bexec(Sync)?\s*\(\s*[`'"][^`'"]*[`'"]?\s*\+/,
  },
  {
    id: "child-process-template",
    description: "exec() with a template literal containing interpolation",
    severity: "high",
    pattern: /\bexec(Sync)?\s*\(\s*`[^`]*\$\{/,
  },
  {
    id: "inner-html",
    description: "Assignment to innerHTML can introduce XSS",
    severity: "high",
    pattern: /\.innerHTML\s*=/,
    unless: /DOMPurify|sanitize/i,
  },
  {
    id: "react-dangerous-html",
    description: "dangerouslySetInnerHTML can introduce XSS",
    severity: "high",
    pattern: /dangerouslySetInnerHTML/,
    unless: /DOMPurify|sanitize/i,
  },
  {
    id: "weak-hash",
    description: "Weak hash algorithm (md5/sha1)",
    severity: "medium",
    pattern: /createHash\s*\(\s*['"`](md5|sha1)['"`]/i,
  },
  {
    id: "insecure-random",
    description: "Math.random() is not cryptographically secure",
    severity: "low",
    pattern: /Math\.random\s*\(/,
  },
  {
    id: "settimeout-string",
    description: "setTimeout/setInterval with a string argument behaves like eval",
    severity: "high",
    pattern: /\bset(Timeout|Interval)\s*\(\s*['"`]/,
  },
  {
    id: "spawn-shell-true",
    description: "child_process with shell:true enables shell injection",
    severity: "high",
    pattern: /\bspawn(Sync)?\s*\([^)]*shell\s*:\s*true/,
  },
  {
    id: "document-write",
    description: "document.write() can introduce XSS",
    severity: "medium",
    pattern: /\bdocument\.write(ln)?\s*\(/,
    unless: /DOMPurify|sanitize/i,
  },
  {
    id: "sql-concat",
    description: "SQL query built with string concatenation (injection risk)",
    severity: "high",
    pattern: /(SELECT|INSERT|UPDATE|DELETE)\b[^;'"`]*['"`]\s*\+\s*\w/i,
  },
  {
    id: "tls-reject-unauthorized",
    description: "TLS certificate validation disabled",
    severity: "critical",
    pattern: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"`]?0/,
  },
  {
    id: "hardcoded-secret",
    description: "Possible hard-coded secret",
    severity: "high",
    pattern: /(?:password|passwd|secret|api[_-]?key|token|auth)\s*[:=]\s*['"`][^'"`\s]{12,}['"`]/i,
    unless: /process\.env|import\.meta\.env/,
  },
];

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};
