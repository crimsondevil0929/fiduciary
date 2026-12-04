# Outcome statement vectors

Made once, on 2026-12-04, by the standalone `fiduciary-meter` 0.5.2 prototype, before it moved
into this package as `fiduciary meter`. Nothing here is regenerated: `tests/test_arm_vectors.py`
requires `fiduciary.meter` to rebuild these files byte for byte.

| File | What it is |
|---|---|
| `inputs/` | A synthetic closed month shaped like Zendesk's exports (`fiduciary meter demo --zendesk`, seed 2026). No real customer data. |
| `statement.json` | The signed statement for `inputs/`, issued `2026-11-25T12:00:00Z`: 107 billed lines, USD 36.50 disputed. |
| `statement.cosign.json` | An auditor's counter-signature of it, signed `2026-11-26T09:00:00Z`. |

The keys are test keys that protect nothing: each Ed25519 seed is the SHA-256 of a label.

| Role | Seed | Public key |
|---|---|---|
| buyer (statement) | SHA-256 of `fiduciary meter vector: buyer` | `ed25519:8aabda89b833aaa1f2562e6734d6a785e9c850259f5b4f95c0d6ea0da66b8a81` |
| auditor | SHA-256 of `fiduciary meter vector: auditor` | `ed25519:fa98f98f52c4fd97a0dcf39b14c89f476d91be9ebe549c332f909af4a6c87bce` |

Check them yourself:

```
fiduciary meter verify vectors/meter/statement.json --inputs vectors/meter/inputs \
  --key ed25519:8aabda89b833aaa1f2562e6734d6a785e9c850259f5b4f95c0d6ea0da66b8a81 \
  --cosigner auditor=ed25519:fa98f98f52c4fd97a0dcf39b14c89f476d91be9ebe549c332f909af4a6c87bce
```

The format is in [`docs/METER_STATEMENT.md`](../../docs/METER_STATEMENT.md).
