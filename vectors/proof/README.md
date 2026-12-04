# Proof verdict vectors

Made once, on 2026-12-04, by the standalone `fiduciary-proof` 0.3.0 prototype, before it moved
into this package as `fiduciary proof`. Nothing here is regenerated: `tests/test_arm_vectors.py`
requires `fiduciary.proof` to build the same demo repository (the same commit ids) and to
replay both verdicts against it.

| File | What it is |
|---|---|
| `honest.bundle.json` | A change that folds accented letters in `slugify`, with a test that fails before it and passes after. |
| `honest.verdict.json` | Its signed verdict: `verified`. |
| `overclaim.bundle.json` | A change that only edits a docstring, adds a test that passed all along, and reports that it failed before. |
| `overclaim.verdict.json` | Its signed verdict: `contradicted`. The check passes without the change, so it does not show the problem the change claims to fix. |

The runner's key is a test key that protects nothing: its Ed25519 seed is the SHA-256 of
`fiduciary proof vector: runner`, and its public key is
`ed25519:cb5dbed38d1a63e0d880f03fa8195c0986237a90c7823d303d70033cfea047f7`.

Replay one yourself. The demo command builds the repository both bundles name, and the replay
runs each check in clean copies of its two commits:

```
fiduciary proof demo --out proof-demo
fiduciary proof check vectors/proof/honest.verdict.json \
  --key ed25519:cb5dbed38d1a63e0d880f03fa8195c0986237a90c7823d303d70033cfea047f7 \
  --bundle vectors/proof/honest.bundle.json --replay --repo proof-demo/repo --allow-run
```

The formats are in [`docs/PROOF_FORMAT.md`](../../docs/PROOF_FORMAT.md).
