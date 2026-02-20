#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { scan } from "./scanner.js";
import { toSarif } from "./index.js";
import { SEVERITY_ORDER, type Severity } from "./rules.js";

interface Args {
  target: string;
  format: "text" | "json" | "sarif";
  output?: string;
  minSeverity?: Severity;
  failOn?: Severity;
  help: boolean;
}

function parse(argv: string[]): Args {
  const a: Args = { target: ".", format: "text", help: false };
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") a.help = true;
    else if (arg === "-f" || arg === "--format") a.format = argv[++i] as Args["format"];
    else if (arg === "-o" || arg === "--output") a.output = argv[++i];
    else if (arg === "-s" || arg === "--min-severity") a.minSeverity = argv[++i] as Severity;
    else if (arg === "--fail-on") a.failOn = argv[++i] as Severity;
    else if (arg.startsWith("-")) {
      console.error(`[!] unknown option ${arg}`);
      process.exit(2);
    } else positional.push(arg);
  }
  if (positional.length) a.target = positional[0];
  return a;
}

const COLORS: Record<string, string> = {
  critical: "\x1b[41m\x1b[37m",
  high: "\x1b[31m",
  medium: "\x1b[33m",
  low: "\x1b[36m",
};
const RESET = "\x1b[0m";

function usage() {
  console.log(`codesentry - static security scanner for JS/TS

Usage: codesentry [options] [path]

Options:
  -f, --format <fmt>       text (default), json, sarif
  -o, --output <file>      write report to a file
  -s, --min-severity <s>   critical | high | medium | low
      --fail-on <s>        exit 1 only at/above this severity (default: any finding)
  -h, --help               this help

Exit code is 1 when any finding is reported (or, with --fail-on, at that severity or worse).`);
}

function main() {
  const args = parse(process.argv.slice(2));
  if (args.help) {
    usage();
    return 0;
  }

  const findings = scan(args.target, { minSeverity: args.minSeverity });

  let report: string;
  if (args.format === "json") {
    report = JSON.stringify(findings, null, 2);
  } else if (args.format === "sarif") {
    report = JSON.stringify(toSarif(findings), null, 2);
  } else {
    const useColor = process.stdout.isTTY && !args.output;
    const lines = findings.map((f) => {
      const tag = useColor ? `${COLORS[f.severity]}${f.severity.toUpperCase()}${RESET}` : f.severity.toUpperCase();
      return `${f.file}:${f.line}:${f.column}  [${tag}] ${f.rule} - ${f.description}\n    ${f.snippet}`;
    });
    const counts = findings.reduce<Record<string, number>>((acc, f) => {
      acc[f.severity] = (acc[f.severity] ?? 0) + 1;
      return acc;
    }, {});
    lines.push(
      `\n${findings.length} finding(s)` +
        (findings.length
          ? " (" + Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(", ") + ")"
          : ""),
    );
    report = lines.join("\n");
  }

  if (args.output) {
    writeFileSync(args.output, report);
    console.error(`[*] report written to ${args.output}`);
  } else {
    console.log(report);
  }

  if (args.failOn) {
    const threshold = SEVERITY_ORDER[args.failOn];
    return findings.some((f) => SEVERITY_ORDER[f.severity] <= threshold) ? 1 : 0;
  }
  return findings.length ? 1 : 0;
}

process.exit(main());
