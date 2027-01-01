# veil

**Provably-pure secret & PII detection, redaction, and keyed HMAC-SHA256 pseudonymization written in [Heart](https://heart.hottub.tech/) ([`joinhottub/heartlang`](https://github.com/joinhottub/heartlang)), with 8 Lean 4.35.0–certified security kernels (`heart prove`), a `pkg/mcp` guard, native CLI, and a Heart-sealed WebAssembly module.**

Built and open-sourced by [GoMain EV, Inc.](https://gomain.com/) — try the live offline Heart WebAssembly workbench at **[gomain.com/veil/](https://gomain.com/veil/)**.

---

## Why `veil` is written in Heart

[Heart (`Heart by Hottub`)](https://heart.hottub.tech/) pairs capability-typed systems programming (`caps: []`, `needs`/`provide`, offline deterministic `--engine vm` testing, and `pkg/verify`) with **Lean 4.35.0 formal verification (`heart prove`)** and **sealed, zero-SIMD WebAssembly sandboxing (`heart build-wasm` + `heart seal-wasm`)**.

In most languages, "this redactor does no I/O, reads no clock, and validates SSN, span and policy bounds safely" is a convention you have to audit by hand. In Heart:

1. **Compile-time capability purity (`caps: []`, no `ffi`):** [`package.blood`](package.blood) declares `caps: []` and no `ffi`, verified by `heart inspect` (`"deckScopes": ["deck.scope.pure"]`, `"declaredNeeds": []`, `"manifestAllowFfi": false`). The compiler refuses file, network, environment, stdio, system-clock (`std.sys.Clock`), and `std.Unsafe` access in the core (and `veil` uses neither `std.perf.now_ns()` nor `dbg`).
2. **Mechanical Lean 4.35.0 proofs (`heart prove`):** Eight core validation, bounds, policy, and idempotence kernels in [`src/certified_kernels.blood`](src/certified_kernels.blood) are marked `/// @certified` + `/// @ensures(...)`, auto-extracted by `heart prove` into [`verified/src/certified.rs`](verified/src/certified.rs), and mechanically proved in **Lean 4.35.0** via `hm-leanrust prove` (`16` theorems, `0 sorry`, standard Lean axioms only). Each kernel meets its contract for every input and can't overflow. `Prove.lean` also holds 8 non-interference theorems, which say nothing here because no input is secret:
   - Certificate fingerprint: `blake3:303e5733ec37e61e53bec17f41eecfa0fb877fe469750ed7af146a26290390f7` ([`verified/certificate.json`](verified/certificate.json), [`verified/CERTIFICATE.txt`](verified/CERTIFICATE.txt), [`verified/Prove.lean`](verified/Prove.lean)).
3. **Heart-sealed WebAssembly (`heart build-wasm` + `heart seal-wasm`):** Compiles with `BLOOD_CPU=-mno-simd128` and `--wasm-stack-size 65536`, then seals fail-closed to **`<= 64` memory pages (4 MiB ceiling)** (`2` initial pages / 128 KiB, `0` host imports, **51 KB Brotli / 68 KB gzipped / 172 KB raw**).

Every finding carries structured evidence — exact UTF-8 byte span, category, stated confidence, rule ID, and why it fired — and **never echoes the raw secret**.

## Workspace layout

Capability boundaries are enforced at the package level:

| Package / Artifact | Path | Capabilities / Trust Tier | Purpose |
|---|---|---|---|
| `veil` | `.` | `caps: []` (pure, zero runtime deps) | Core linear-time byte scanner, overlap resolver, Redact / Number / RFC 4231 HMAC-SHA256 Pseudonymize, RFC 8259 JSON scrubber, and 8 `@certified` Heart kernels |
| `verified/` | `verified/` | Lean 4.35.0 (`leanrust-core-3`, `0 sorry`) | Auto-extracted `certified.rs`, `Prove.lean`, `CERTIFICATE.txt`, and `certificate.json` (`blake3:303e5733...`) |
| `veil.mcp` | `mcp/` | `caps: []` (pure, deps: `veil`, `mcp`) | Native scrubber for `mcp.Tool.Result`, `mcp.Content`, `mcp.Prompt.Result`, and `mcp.JsonObject` tool arguments |
| `veil.cli` | `cli/` | `caps: [.Fs, .Stdio, .Env]` | 359 KB native CLI (`veil scan \| redact \| number \| pseudo`) for stdin, files, JSON, CI (`--fail-on-findings`), and pre-commit hooks |
| `veil.wasm` | `wasm/` | `caps: []` (`@export` only, 0 host imports) | Heart-sealed `wasm32-unknown-unknown` module (`-mno-simd128`, `64 KiB` stack, `<= 64` pages, 51 KB Brotli) powering [gomain.com/veil/](https://gomain.com/veil/) |

## Lean 4.35.0 Certified Kernels (`src/certified_kernels.blood`)

| Kernel | `@ensures` | What Lean 4.35.0 proves (`0 sorry`) |
|---|---|---|
| `admit_veil_ssn_parts` | 3 | Rejects SSA-invalid `000`, `666`, `900+`, `00` group, `0000` serial, and out-of-range parts |
| `admit_veil_card_prefix` | 3 | Rejects any length outside `13..=19`; accepts 16-digit Visa and 15-digit Amex. The code also matches Mastercard, Discover, JCB and Diners prefixes, and the Luhn checksum runs separately; neither is part of this contract |
| `admit_veil_span_bounds` | 2 | Half-open byte span invariant `lo < hi <= input_len` |
| `veil_spans_overlap` | 2 | Exact symmetry and disjointness of half-open byte intervals |
| `admit_veil_policy` | 4 | Fail-closed category and confidence enforcement (never admits disabled categories or low confidence) |
| `admit_veil_url_user_byte` | 2 | Strictly forbids `[`, `]`, `:`, `@` in URL credential usernames — formal idempotence guard for `[URL_CREDENTIAL:...]` |
| `admit_veil_auth_lead_byte` | 2 | Strictly forbids `[`, `]`, NUL, space at start of auth tokens — formal idempotence guard for `[AUTH_TOKEN:...]` |
| `admit_veil_wasm_output` | 2 | Fail-closed `<= 1 MiB` bounded output buffer gate inside Heart’s `<= 64`-page Wasm sandbox |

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
- `pii.ssn` — US Social Security Numbers gated by Lean-certified `admit_veil_ssn_parts`
- `pii.card_luhn` — Payment card numbers validated by both **Luhn mod-10 checksum** and Lean-certified `admit_veil_card_prefix`
- `pii.phone` — NANP phone numbers (`+1 (...)` / `(...)` High; hyphenated `NXX-NXX-XXXX` Medium)

## Modes

1. **`.Redact`** — replaces matches with `[AWS_ACCESS_KEY]`, `[EMAIL]`, `[PAYMENT_CARD]`, etc.
2. **`.Number`** — replaces with `[EMAIL_1]`, `[EMAIL_2]`, assigning the same number whenever the same entity recurs within a document or JSON payload.
3. **`.Pseudonymize { key }`** — replaces with `[EMAIL:89d91f46b071]` using domain-separated pure-Heart **RFC 4231 HMAC-SHA256** (`HMAC-SHA256(key, "veil:v1:" || label || "\0" || raw)`), truncated to 48 bits lowercase hex so anonymized records stay joinable across systems without revealing the underlying value.

The SHA-256 and HMAC-SHA256 are `veil`'s own Heart code. They pass the FIPS 180-4 and RFC 4231 test vectors but haven't been independently audited. Use them for these pseudonyms, not for passwords, sign-in, signatures or tokens.

## Quickstart

Add `veil` to your Heart `package.blood`:

```blood
Package {
    name: "my_agent"
    caps: []
    deps: [
        Dep {
            name: "veil"
            source: .Git { url: "https://github.com/GoMainNetwork/veil", tag: "v0.2.0" }
            caps: []
        }
    ]
}
```

### Scrub plain text or structured JSON

```blood
namespace my_agent

pub fn clean_log(line: str) -> str {
    let report = veil.scrub(line, .Pseudonymize { key: "team-hmac-key" })
    report.text
}

pub fn clean_payload(raw_json: str) -> veil.JsonReport fails { std.json.Bad } {
    veil.scrub_json(raw_json, .Number, veil.Policy.high_confidence())
}
```

### Guard MCP tool results (via `veil.mcp`)

```blood
let guarded = veil.mcp.scrub_tool_result(move tool_result, .Redact)
// guarded.result has clean text blocks, structuredContent, embedded resources, and _meta
// guarded.findings carries JSON paths (e.g. "$.content[0].text", "$.structuredContent.token")
```

### Heart Toolchain Workflow

```sh
# 1. Typecheck & Heart Trust Envelope inspection (caps: [], deck.scope.pure)
heart check
heart inspect src/certified_kernels.blood --pkg package.blood

# 2. Extract @certified kernels and certify in Lean 4.35.0 via Hottub Mesh
heart prove src/certified_kernels.blood --out verified/src/certified.rs
hm-leanrust prove --out-dir verified verified/src/certified.rs

# 3. Run offline deterministic VM tests (`veil`, `veil.mcp`) + `pkg/verify` properties
heart test veil veil.mcp

# 4. Build & seal Heart WebAssembly (-mno-simd128, 64 KiB stack, <= 64 pages, wasm-opt -Oz)
heart build-wasm veil.wasm --lto full -o build/veil.raw.wasm
heart seal-wasm build/veil.raw.wasm build/veil.sealed.wasm --max-pages 64 --opt

# 5. Optional deterministic musical sonification of certification (`heart-score/v1`)
heart sonify certified
```

## Links

- **Live Offline Playground:** https://gomain.com/veil/
- **Heart Language:** https://heart.hottub.tech · https://github.com/joinhottub/heartlang
- **Heart Community:** https://hottub.dev/communities/heart · [@buildinheart](https://x.com/buildinheart)

## License

MIT — © 2026 [GoMain EV, Inc.](https://gomain.com/)
