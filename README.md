# codesentry

Static security scanner for JS/TS codebases. Written in TypeScript.

## Features

- rules for eval, command injection, XSS, weak crypto, TLS bypass, hard-coded secrets
- severity grading, text / JSON / SARIF output, CI exit code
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
```

## Requirements

Node.js 18+ and npm.

## Scope / ethics

A security tool — only use it against systems you own or are explicitly authorised to test.

## Credits & license

Reworked from [avivgerz-hue/vibe-shield](https://github.com/avivgerz-hue/vibe-shield) by avivgerz,
used under the MIT License (kept in `LICENSE`). This version is a substantial
rewrite — restructured into multiple files/packages with new features — and significant
new code is Copyright (c) 2026, released under the same MIT License.
