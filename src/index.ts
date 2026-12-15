export { scan, scanFile, type Finding, type ScanOptions } from "./scanner.js";
export { RULES, SEVERITY_ORDER, type Rule, type Severity } from "./rules.js";

import type { Finding } from "./scanner.js";

/** Render findings as a SARIF 2.1.0 document (for GitHub code scanning etc.). */
export function toSarif(findings: Finding[]): object {
  const levelFor = (s: string) =>
    s === "critical" || s === "high" ? "error" : s === "medium" ? "warning" : "note";
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: { driver: { name: "codesentry", informationUri: "", rules: [] } },
        results: findings.map((f) => ({
          ruleId: f.rule,
          level: levelFor(f.severity),
          message: { text: `${f.description}: ${f.snippet}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line, startColumn: f.column },
              },
            },
          ],
        })),
      },
    ],
  };
}
