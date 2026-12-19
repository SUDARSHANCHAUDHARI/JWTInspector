# JWTInspector

![License](https://img.shields.io/badge/License-MIT-green) ![Python](https://img.shields.io/badge/Python-3.9%2B-blue) ![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)

> Decode a JWT offline and get a severity-graded list of weak spots.

JWTInspector is a small command-line tool that decodes a JSON Web Token, prints the header and payload, and flags common problems such as `alg: none`, weak HMAC secrets, bad expiry claims and risky headers. It does not verify signatures unless you ask, and then only HMAC. A single-file `index.html` does the same decoding in the browser, with no network calls.

## Screenshots

![JWTInspector browser page](screenshots/inspector.jpg)

The page shows the bundled fake sample token.

## Overview

Use it to review tokens from your own apps or from a lab. Nothing leaves your machine. The tests use only fake, hand-made tokens.

## Features

- Decodes header and payload without verifying
- Flags `alg: none` and an empty signature
- Flags HS256, HS384 or HS512 tokens signed with a short or guessable secret, checked offline against a built-in list, every secret up to 3 lowercase letters or digits, and your own `--wordlist` file
- Flags missing `exp`, very long expiry, expired tokens and `nbf` in the future
- Flags missing `iss` and `aud`
- Flags `kid` values that look like path traversal, SQL or command injection
- Flags `jku`, `x5u` and embedded `jwk` headers
- Flags claims whose names look like secrets, keys, passwords or personal data
- Optional `--verify-secret` to check an HMAC signature (HS256, HS384, HS512 only)
- Severity levels (critical, high, medium, low, info) and `--json` output
- Browser version in `index.html`: paste a token and get the same decode and checks. It tries the built-in secret list and any extra secrets you paste, but skips the 3-character brute force

## Usage

```bash
python3 jwtinspect.py <token>
python3 jwtinspect.py <token> --json
python3 jwtinspect.py <token> --wordlist words.txt
python3 jwtinspect.py <token> --verify-secret 'my-secret'
echo '<token>' | python3 jwtinspect.py -
```

Try it on the bundled fake token. The first run does not guess the secret. The second run adds a small wordlist and finds it:

```bash
python3 jwtinspect.py "$(cat samples/weak-hs256.jwt)"
python3 jwtinspect.py "$(cat samples/weak-hs256.jwt)" --wordlist samples/wordlist.txt
```

Exit code is 0 when nothing at medium or above is found, 1 when something is, and 2 on a bad token.

Limits: a token longer than 32,768 characters, or a payload or header nested more than 64 levels, is refused with exit code 2. The secret check hashes the whole token once per guess, so a huge token would run for minutes. `python3 jwtinspect.py --version` prints the version, and the script is executable. Ctrl-C exits with 130.

Run the tests:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```

Browser version: open `index.html` in any modern browser. It works offline, from a file.

## Requirements

- Python 3.9 or newer, standard library only
- Any modern browser for `index.html`

## Safe Use

This tool is for tokens you own or have written permission to review. The guessable-secret check is an offline comparison against a short list or your own wordlist. It makes no network requests and does not try to break production systems. All sample tokens in this repo are fake.

## Tech Stack

- Python (standard library: `base64`, `json`, `hmac`, `hashlib`, `argparse`)
- Vanilla HTML and JavaScript (Web Crypto) for the browser version

## License

MIT © 2026 Sudarshan Kishor Chaudhari (SudarshanTechLabs) — see [LICENSE](LICENSE).

---

## About

I'm Sudarshan Kishor Chaudhari, a Senior Quality Engineer, Test Automation specialist, and AI systems builder based in Bangkok, Thailand.

I have 13+ years of experience in software quality engineering, working across SaaS, fintech, gaming, web, mobile, cloud, and digital signage platforms. My background combines hands-on test automation with QA leadership, test strategy, CI/CD, release quality, production investigation, and cross-platform validation.

Alongside my professional QA career, I run [SudarshanTechLabs](https://sudarshantechlabs.com/), my independent engineering and product lab where I design, build, test, and ship software across Android, web, AI, cybersecurity, developer tooling, and cross-platform applications.

### What I work on

- ⚙️ **Quality Engineering & Test Automation** — Playwright, Selenium, Cypress, Appium, API testing, automation frameworks, end-to-end testing, CI/CD, release gates, GitHub Actions, risk-based testing, and production validation
- 🤖 **AI Systems & Automation** — AI agents, multi-agent orchestration, MCP servers, AI-assisted QA, prompt tooling, developer workflows, automation systems, and Claude Code plugins
- 📱 **Mobile & Cross-Platform Applications** — Android applications built with Kotlin and Jetpack Compose, Google Play releases, automated build and publishing pipelines, and cross-platform development spanning iOS, web, Windows, and macOS
- 🌐 **Web Applications & Platforms** — Full-stack applications using Next.js, TypeScript, Firebase, Cloudflare, REST APIs, and modern web infrastructure
- 🛠️ **Developer Tooling & CLI Engineering** — Rust, Python, TypeScript, CLI utilities, multi-repository tooling, build automation, release tooling, and engineering productivity systems
- 🛡️ **Cybersecurity & Observability** — Threat detection, log analysis, security auditing, vulnerability assessment, monitoring, and security-focused developer tools
- 📺 **Digital Signage & Device Platforms** — Content validation, playback testing, device compatibility, production investigation, monitoring, and QA across diverse hardware and operating-system environments

My work sits at the intersection of quality engineering, automation, AI, and software development. I approach products with a QA mindset from the beginning: understanding failure modes, designing for testability, automating repetitive work, and building release confidence into the engineering process.

Through SudarshanTechLabs, I also build products and tools from idea to production, covering architecture, development, testing, CI/CD, release automation, monitoring, and ongoing maintenance.

🌐 [sudarshantechlabs.com](https://sudarshantechlabs.com/) · 💼 [LinkedIn](https://linkedin.com/in/sudarshan-chaudhari) · 🐙 [GitHub](https://github.com/SUDARSHANCHAUDHARI) · ✉️ [sunny.sudarshan@gmail.com](mailto:sunny.sudarshan@gmail.com)
