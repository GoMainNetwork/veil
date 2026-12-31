# veil

**Provably-pure secret & PII detection, redaction, and keyed HMAC-SHA256 pseudonymization for the [Blood](https://blood-lang.org/) programming language, MCP, CLI, and WebAssembly.**

Built and open-sourced by [GoMain EV, Inc.](https://gomain.com/) — try the live offline Blood WebAssembly playground at **[gomain.com/veil/](https://gomain.com/veil/)**.

---

## Why `veil` exists

Blood is built for fast systems software and AI coding agents — and ships first-party `pkg/mcp`. Yet agents, MCP tool servers, HTTP logs, and traces can accidentally leak private keys, cloud tokens, JWTs, credentials in URLs, or personal data.

In most languages, "this redactor does no I/O and reads no clock" is a convention you have to audit by hand. In Blood, **`veil` declares `caps: []` in [`package.blood`](package.blood)** — the compiler itself enforces that the entire core engine cannot touch the file system, network, clock, environment, stdio, FFI, or `std.Unsafe`.

Every finding carries structured evidence — exact UTF-8 byte span, category, stated confidence, rule ID, and why it fired — and **never echoes the raw secret**.

## Workspace layout

Capability boundaries are enforced at the package level:

| Package | Path | Capabilities | Purpose |
|---|---|---|---|
| `veil` | `.` | `caps: []` (pure, zero runtime deps) | Core scanner, overlap resolver, Redact / Number / HMAC-SHA256 Pseudonymize, structured JSON scrubber |
| `veil.mcp` | `mcp/` | `caps: []` (pure, deps: `veil`, `mcp`) | Native scrubber for Blood’s first-party `mcp.Tool.Result`, `mcp.Content`, `mcp.Prompt.Result`, and `mcp.JsonObject` |
| `veil.cli` | `cli/` | `caps: [.Fs, .Stdio, .Env]` | Native CLI (`veil scan \| redact \| number \| pseudo`) for stdin, files, CI, and pre-commit hooks |
| `veil.wasm` | `wasm/` | `caps: []` (`@export` only, zero host imports) | Standalone `wasm32-unknown-unknown` module (44 KB Brotli / 50 KB gzipped / 113 KB raw) powering [gomain.com/veil/](https://gomain.com/veil/) |

## Detectors

All detectors are pure linear-time byte scanners — **no regex engine, no backtracking (ReDoS-proof), no `std.Unsafe`**, and safe across arbitrary multi-byte UTF-8.

**Secrets (11 rules)**
- `secret.pem_private_key` — PEM private key blocks (`RSA`, `EC`, `OPENSSH`, `ENCRYPTED`, `PGP`, generic)
- `secret.aws_access_key` — AWS IAM access key IDs (`AKIA`, `ASIA`, `ABIA`, `ACCA`)
- `secret.github_token` — GitHub personal, OAuth, and fine-grained PATs (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`)
- `secret.anthropic_key` — Anthropic API keys (`sk-ant-...`)
- `secret.openai_key` — OpenAI scoped (`sk-proj-`, `sk-svcacct-`, `sk-admin-`) and legacy keys
- `secret.stripe_key` — Stripe secret/restricted keys (`sk_live_`, `rk_live_` High; `sk_test_`, `rk_test_` Medium)
- `secret.slack_token` — Slack bot, user, and app tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`, `xapp-`)
- `secret.google_api_key` — Google API keys (`AIza` + 35 chars)
- `secret.jwt` — 3-segment base64url JSON Web Tokens (`eyJ...`)
- `secret.url_credential` — `scheme://user:password@host` (scrubs only `user:password`, keeping scheme and host intact)
- `secret.auth_header` — `Authorization: Bearer ...` and `Authorization: Basic ...` tokens

**Personal data (4 rules)**
- `pii.email` — RFC-structured email addresses with valid domain TLD
- `pii.ssn` — US Social Security Numbers validated against SSA area/group/serial rules (rejects `000`, `666`, `9xx`, `00`, `0000`)
- `pii.card_luhn` — Payment card numbers validated by both **Luhn mod-10 checksum** and IIN prefix (Visa, Mastercard, Amex, Discover, JCB, Diners)
- `pii.phone` — NANP phone numbers (`+1 (...)` / `(...)` High; hyphenated `NXX-NXX-XXXX` Medium)

## Modes

1. **`.Redact`** — replaces matches with `[AWS_ACCESS_KEY]`, `[EMAIL]`, `[PAYMENT_CARD]`, etc.
2. **`.Number`** — replaces with `[EMAIL_1]`, `[EMAIL_2]`, assigning the same number whenever the same entity recurs within a document or JSON payload.
3. **`.Pseudonymize { key }`** — replaces with `[EMAIL:c8bcde357c53]` using domain-separated pure-Blood **RFC 4231 HMAC-SHA256** (`HMAC-SHA256(key, "veil:v1:" || label || "\0" || raw)`), truncated to 48 bits lowercase hex so anonymized records stay joinable across systems without revealing the underlying value.

## Quickstart

Add `veil` to your `package.blood`:

```blood
Package {
    name: "my_app"
    deps: [
        Dep {
            name: "veil"
            source: .Git { url: "https://github.com/GoMainNetwork/veil", tag: "v0.1.0" }
            caps: []
        }
    ]
}
```

### Scrub plain text or structured JSON

```blood
namespace my_app

pub fn clean_log(line: str) -> str {
    let report = veil.scrub(line, .Pseudonymize { key: "team-hmac-key" })
    report.text
}

pub fn clean_payload(raw_json: str) -> veil.JsonReport fails { std.json.Bad } {
    veil.scrub_json(raw_json, .Number, veil.Policy.high_confidence())
}
```

### Scrub Blood `pkg/mcp` tool results (via `veil.mcp`)

```blood
let guarded = veil.mcp.scrub_tool_result(move tool_result, .Redact)
// guarded.result has clean text blocks, structuredContent, embedded resources, and _meta
// guarded.findings carries JSON paths (e.g. "$.content[0].text", "$.structuredContent.token")
```

### Native CLI

```sh
blood build veil.cli.main --release -o build/veil

echo "AWS=AKIAIOSFODNN7EXAMPLE email=alice@gomain.com" | ./build/veil redact --report-json
./build/veil pseudo --key "$VEIL_KEY" --json payload.json
./build/veil scan --fail-on-findings log.txt
```

### WebAssembly (`wasm32-unknown-unknown`)

```sh
blood build veil.wasm --release --opt z --lto full --target wasm32-unknown-unknown --emit cdylib -o build/veil.wasm
```

Exports `veil_version` and `veil_scrub` plus Blood’s `blood_alloc` / `blood_free` with **zero host imports** (`{}`).

## Verification

`veil` is verified with Blood’s `blood lint`, unit tests, NIST FIPS 180-4 & RFC 4231 test vectors, Blood’s built-in VM fuzzer, and `pkg/verify`:

- **Idempotence** (`verify.property`): `scrub(scrub(s, mode).text, mode).text == scrub(s, mode).text` and `scan(scrub(s, mode).text).is_empty()` across all 3 modes on arbitrary UTF-8 and synthetic mixed corpora.
- **Span & UTF-8 safety** (`verify.property` + `--fuzz`): every finding satisfies `start < end <= s.len()`, valid UTF-8 char boundaries, strict sorting, and zero overlap.
- **Non-vacuous coverage** (`verify.ReachTracker`): proves every one of the 15 detector kinds fires during property verification.
- **Key separation & determinism** (`verify.property`): identical `(key, raw)` always produces the same tag; distinct keys separate tags.
- **JSON round-trip integrity** (`verify.property`): `scrub_json` always outputs valid RFC 8259 JSON whose second pass is clean.
- **Zero-IO CLI tests**: `veil.cli` tests run in-memory via `provide { std.sys.MemFs, std.sys.Env.Test, std.sys.Stdio.Capture }`.

Run locally with Blood `0.0.28`:

```sh
blood check
blood lint
blood test
blood test veil -k fuzz --fuzz 5s
```

## License

MIT — © 2026 [GoMain EV, Inc.](https://gomain.com/)
