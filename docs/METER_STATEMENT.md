# The outcome statement format (FIDU1 `outcome-statement`, version 1)

Versions in brackets, such as (0.4.0), are the meter's own, which every statement records in
its `meter` field. They began in the standalone `fiduciary-meter` prototype; since 1.23.0 the
meter ships in `interlock-fiduciary` and still records `fiduciary-meter` 0.5.2 with
`outcome-rules/v2`, so a statement the prototype made rebuilds the same.

A statement is one JSON object, written as canonical bytes followed by a newline.

**Values allowed:**
- strings;
- integers up to 2^53 - 1;
- booleans;
- null;
- arrays and objects.

There are no floats anywhere: money is in cents and shares are in basis points.

**Canonical form:** RFC 8785 for that domain. Object keys are sorted by UTF-16 code units, and
there is no whitespace.

## Fields

| Field | What it holds |
|---|---|
| `v` | `"FIDU1"` |
| `type` | `"outcome-statement"` |
| `meter` | `name`, `version`, and `rules` (`outcome-rules/v2`) |
| `contract` | `name`; `digest` (SHA-256 of the contract's canonical bytes); `currency`; `period` (`start`, `end`, with the end not included) |
| `inputs` | For each input file, the SHA-256 of its bytes, or null for an optional file that was absent. A table read from JSON is listed under its `.json` name (0.2.0) |
| `coverage` | `tables` (each table and the file it came from, or null), `rows` (rows read from each), `skipped` (`invoice_zero_amount`: invoice rows that billed nothing and were left out, 0.4.0), and `not_checked`: each check the inputs could not support, as `{"check", "extent": "none" or "partial", "why"}` (0.3.0) |
| `invoice_total` | null, or the invoice's stated total held against the line-level export: `stated_cents`, `source` (`invoice_total.json`, or `run option` for `fiduciary meter run --billed-total`), `note`, `export_cents`, `difference_cents` (stated minus export) and `matches` (0.4.0) |
| `totals` | `lines`, `billed_cents`, `supported_cents`, `disputed_cents`, `disputed_share_bp`, `overcharge_cents`, `by_verdict`, `by_rule`, `sampled_lines`, `reviewed` |
| `lines` | One object per invoice line, in invoice order (below) |
| `issued_at` | When it was signed: UTC, microseconds, `Z` |
| `issuer` | `{"key": "ed25519:<64 hex>"}` |
| `sig` | `{"alg": "ed25519", "key_id": "<16 hex>", "signature": "<128 hex>"}` |

Each object in `lines` holds:

- `line`, `conversation`, `billed`, `billed_at`, `amount_cents`;
- `meter_verdict` and `verdict`. The verdict is the meter's, or the reviewer's where a
  reviewer may overrule it;
- `supported_cents`;
- `sampled`;
- `findings`: a list of `{"rule", "effect", "detail", "evidence", "overcharge_cents"}`;
- `review`: null, or `{"verdict", "reviewer", "note"}`.

The contract's outcome types are its own (0.4.0). `contract.json` may name them in
`outcomes`; when it does not, they are Intercom's four (`resolution`, `procedure_handoff`,
`qualification`, `disqualification`). `assumable` lists the types that count as assumed when
the customer never confirmed them (by default `resolution`, if the contract names it), and
`vendor` (such as `zendesk`) shapes the dispute packet, not the rules.

## Signing

The construction is the same as every FIDU1 document's:

```
signing_input = "FIDU1/outcome-statement/v1\n" + SHA-512(canonical(statement with sig := {alg, key_id}))
signature     = Ed25519(signing_input)
key_id        = first 16 hex of SHA-256("ARC1/ed25519/v1\n" + raw 32-byte public key)
```

The key id rule matches agentgov and fiduciary. `--key` reads a file holding the 32-byte
Ed25519 seed in hex, as `fiduciary meter keygen` and `fiduciary keygen` write it, or an
unencrypted PKCS #8 PEM key, as the standalone prototype wrote. A key already registered with
Interlock or Fiduciary signs here under the same key id.

## Replay

Everything except `v`, `type`, `issued_at`, `issuer` and `sig` follows from the input files.
To check a statement:

1. Verify the signature.
2. Compare each input file's SHA-256 to `inputs`.
3. Rebuild the rest from those files.

The rebuild must match byte for byte. Two people who build a statement from the same files
get the same lines and totals, whatever key they sign with.

A rebuild must also use the meter version and rules the statement names in `meter`. A newer
meter refuses to vouch for an older statement rather than judge it by rules it was not built
with: check it with the version that built it.
`outcome-rules/v2` (0.5.1) counts a refund, escalation or chargeback with no conversation id
against its customer's latest outcome before it, and no other; `v1` counted it against every
outcome of that customer inside the window.

One figure does not come from a file: a total given with `fiduciary meter run --billed-total`. The
statement records it with `source: "run option"`, and a rebuild uses the recorded figure. It
rests on the issuer's signature alone, where a total in `invoice_total.json` also rests on that
file's SHA-256 in `inputs`. Prefer the file.

## Counter-signatures (`FIDU1/countersignature/v1`, 0.4.0)

A second party (an auditor, a neutral verification service, the vendor) can sign a statement
without changing a byte of it. Counter-signatures live in a sidecar beside the statement,
`statement.cosign.json`:

```
{"v": "FIDU1", "type": "countersignatures",
 "statement": "<SHA-256 of the statement's canonical bytes>",
 "countersignatures": [<entry>, ...]}
```

Each entry is a FIDU1 document:

| Field | What it holds |
|---|---|
| `v` | `"FIDU1"` |
| `type` | `"countersignature"` |
| `statement` | The SHA-256 of the statement's canonical bytes, its signature included |
| `role` | `auditor`, `vendor` or `buyer` |
| `signed_at` | When: UTC, microseconds, `Z` |
| `issuer`, `sig` | As in every FIDU1 document |

It is signed under its own domain:

```
signing_input = "FIDU1/countersignature/v1\n" + SHA-512(canonical(entry with sig := {alg, key_id}))
```

**The sidecar.** Entries are sorted by role, then by key, so the sidecar is the same bytes
whatever order the parties signed in. One key signs at most once per role.

**What `fiduciary meter verify` checks** for each entry:
- its role is one of the three;
- its `statement` is this statement's digest;
- its signature verifies under the key it names.

With `--cosigner ROLE=KEY`, it also requires a good entry in that role by that key, and names
the key it found instead when they differ.

**What breaks a counter-signature.** Editing the statement changes its digest, which breaks
every counter-signature at once, even when the edited statement is signed again.

**What a role means.**
- An auditor checked the statement.
- A vendor received it.
- A buyer stands behind it.

A counter-signature says who signed and in what role, not that they agree with every line.
