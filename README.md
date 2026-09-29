# codesentry

Static security scanner for JS/TS codebases. Written in TypeScript.

## Features

- rules for eval, command injection, XSS, weak crypto, TLS bypass, hard-coded secrets
- extra rules: string setTimeout, `document.write`, `spawn({shell:true})`
- severity grading, text / JSON / SARIF output
- `--fail-on <severity>` to gate CI on a severity threshold
- usable as a library (`scan`, `toSarif`); zero runtime dependencies

## Build

```
npm install && npm run build
```

## Usage

```
node dist/cli.js ./src
node dist/cli.js -f sarif -o report.sarif .
node dist/cli.js -s high .
node dist/cli.js --fail-on high ./src
```

## Requirements

Node.js 18+ and npm.

## Tests

```
npm test
```

CI runs the build and tests on Node 18, 20 and 22 for every push and pull request.

## Scope / ethics

A security tool — only use it against systems you own or are explicitly authorised to test.

## Credits & license

Reworked from [avivgerz-hue/vibe-shield](https://github.com/avivgerz-hue/vibe-shield) by avivgerz,
used under the MIT License (kept in `LICENSE`). This version is a substantial
rewrite — restructured into multiple files/packages with new features — and significant
new code is Copyright (c) 2026, released under the same MIT License.
