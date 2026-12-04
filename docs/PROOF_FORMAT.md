# Bundle and verdict formats

## The bundle (`fidproof/bundle/v1`)

A JSON object. Unknown fields are refused, and so are floats.

| Field | Needed | What it holds |
|---|---|---|
| `schema` | yes | `"fidproof/bundle/v1"` |
| `change` | yes | `base` and `head`: full commit ids (40 or 64 hex), different from each other |
| `claims` | yes | At least one `{"id", "text", "checks"}`. `checks` lists check ids and may be empty, which makes the claim unverifiable |
| `checks` | yes | `{"id", "argv", "before", "after", "timeout_seconds"}`, explained below |
| `environment` | yes | `files` (relative paths) and `digest` (below) |
| `test_paths` | no | Relative paths copied from the head commit over the base commit for the "before" run |
| `reported` | no | Per check id, what the author saw: `{"before": "pass" or "fail", "after": ...}` |
| `author` | no | Short text fields, recorded as given and not checked |

**A check:**

- `argv` is the command as a list. `{python}` stands for the runner's own Python. There is no
  shell.
- `before` is `fail`, `pass`, `any` or `skip`.
- `after` is `pass`, `fail` or `any`.
- `timeout_seconds` runs from 1 to 3600, and defaults to 120.

**Ids** are lower case: letters, digits, `.`, `_` and `-`, at most 64 characters.

**The environment digest** is SHA-256 over the canonical JSON of
`[[file, sha256(file) or null], ...]`, with files sorted by name and read from the head commit.

## The verdict (FIDU1 `proof-verdict`)

A FIDU1 document, written as canonical JSON followed by a newline.

| Field | What it holds |
|---|---|
| `v`, `type` | `"FIDU1"`, `"proof-verdict"` |
| `runner` | `name`, `version`, `python`, `platform` |
| `bundle` | `schema`, `digest` (SHA-256 of the bundle's canonical bytes), `author` |
| `change` | `base`, `head` |
| `environment` | `files`, `claimed`, `observed`, `match` |
| `checks` | Per check: `id`, `argv`, `before` and `after` (each `{"expected", "observed", "exit_codes", "logs"}`), `status`, `details` |
| `claims` | Per claim: `id`, `text`, `checks`, `status` |
| `verdict` | `verified`, `contradicted` or `incomplete` |
| `reasons` | Plain sentences saying why the verdict is not `verified` |
| `issued_at`, `issuer`, `sig` | As in every FIDU1 document |

### Statuses

- **A check** is `verified`, `contradicted`, `flaky` (repeated runs disagreed) or `error` (a
  timeout, or a program that could not start).
- **A claim** is `verified` (all its checks verified), `contradicted` (any check contradicted),
  `unverifiable` (no checks) or `incomplete`.
- **The verdict** is `contradicted` if any claim is, or if the environment does not match. It
  is `verified` if every claim is, and `incomplete` otherwise.

### Signing

```
signing_input = "FIDU1/proof-verdict/v1\n" + SHA-512(canonical(verdict with sig := {alg, key_id}))
```

Ed25519. The key id is the first 16 hex characters of
SHA-256("ARC1/ed25519/v1\n" + raw public key), as in agentgov and fiduciary.

### Replay

A replay runs the bundle again and compares, per check, the observed outcomes and the status,
and then the verdict. It does not compare log contents, because test runners print timings.
