import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { scan, scanFile } from "./scanner.js";
import { RULES } from "./rules.js";
import { toSarif } from "./index.js";

function tmpFile(contents: string, name = "a.js"): string {
  const dir = mkdtempSync(join(tmpdir(), "codesentry-"));
  const f = join(dir, name);
  writeFileSync(f, contents);
  return f;
}

test("detects eval()", () => {
  const found = scanFile(tmpFile("const x = eval(userInput);\n"), "a.js", RULES);
  assert.ok(found.some((f) => f.rule === "eval-use" && f.severity === "critical"));
});

test("detects setTimeout with a string (new rule)", () => {
  const found = scanFile(tmpFile("setTimeout('doThing()', 100);\n"), "a.js", RULES);
  assert.ok(found.some((f) => f.rule === "settimeout-string"));
});

test("detects document.write (new rule)", () => {
  const found = scanFile(tmpFile("document.write(userInput);\n"), "a.js", RULES);
  assert.ok(found.some((f) => f.rule === "document-write"));
});

test("detects spawn with shell:true (new rule)", () => {
  const found = scanFile(tmpFile("spawn('sh', { shell: true });\n"), "a.js", RULES);
  assert.ok(found.some((f) => f.rule === "spawn-shell-true"));
});

test("unless clause suppresses sanitised innerHTML", () => {
  const found = scanFile(tmpFile("el.innerHTML = DOMPurify.sanitize(x);\n"), "a.js", RULES);
  assert.ok(!found.some((f) => f.rule === "inner-html"));
});

test("hardcoded-secret ignores process.env", () => {
  const found = scanFile(tmpFile("const apiKey = process.env.API_KEY;\n"), "a.js", RULES);
  assert.ok(!found.some((f) => f.rule === "hardcoded-secret"));
});

test("codesentry-ignore skips a line", () => {
  const found = scanFile(tmpFile("eval(x); // codesentry-ignore\n"), "a.js", RULES);
  assert.equal(found.length, 0);
});

test("findings carry correct line and column", () => {
  const found = scanFile(tmpFile("\nconst y = eval(z);\n"), "a.js", RULES);
  const hit = found.find((f) => f.rule === "eval-use")!;
  assert.equal(hit.line, 2);
  assert.ok(hit.column > 1);
});

test("scan sorts by severity and filters by minSeverity", () => {
  const f = tmpFile("eval(a);\nconst r = Math.random();\n");
  const all = scan(f);
  assert.equal(all[0].severity, "critical"); // eval sorts before low
  const highOnly = scan(f, { minSeverity: "high" });
  assert.ok(highOnly.every((x) => x.severity === "critical" || x.severity === "high"));
  assert.ok(!highOnly.some((x) => x.rule === "insecure-random"));
});

test("toSarif produces a 2.1.0 document", () => {
  const found = scanFile(tmpFile("eval(x);\n"), "a.js", RULES);
  const doc = toSarif(found) as any;
  assert.equal(doc.version, "2.1.0");
  assert.equal(doc.runs[0].results[0].ruleId, "eval-use");
  assert.equal(doc.runs[0].results[0].level, "error");
});
