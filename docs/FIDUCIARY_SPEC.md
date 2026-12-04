# Fiduciary: mandates, warrants and compliance proofs

**Status:** implemented by `interlock-fiduciary` 1.0.0, and frozen for 1.x
([Conformance](#conformance-100)). Sections 1 to 9 are the contract. Section 10 is the
architecture `interlock-fiduciary` builds it into, and section 11 the roadmap it followed
from 0.1.0 to 1.0.0. Section 12 lists what the contract needs from `interlock` and
`agentgov` that they do not provide yet. [Conformance](#conformance-100) states what 1.0.0
implements, and each gap with its reason; [Traceability](#traceability) maps each
requirement to the phase that built it and the tests that prove it. Where the text was
amended as it was built, it says so, and in which release.
**Applies to:** `interlock-fiduciary` 1.x, against `interlock-escrow` 1.1.0 and
`interlock-agentgov` 1.0.1. *(Amended in 1.3.0: 1.0.0 applied against `interlock-escrow`
1.0.2 and `interlock-agentgov` 1.0.0, 1.1.1 required `interlock-escrow` 1.0.4, and 1.3.0
requires 1.1.0, whose Git substrate the coding-agent pack runs on.)*
**Normative language:** MUST, MUST NOT, SHOULD, MAY per RFC 2119.

---

## Preamble: package boundary

`fiduciary` is a third sibling package and repository: `interlock-fiduciary` on PyPI,
imported as `fiduciary`. It is not a subpackage or an extra of either package below it, and
neither loads it.

```
    fiduciary  ──── imports ───▶  interlock   (permitted)
    fiduciary  ──── imports ───▶  agentgov    (permitted)
    interlock  ──── imports ───▶  fiduciary   (FORBIDDEN)
    agentgov   ──── imports ───▶  fiduciary   (FORBIDDEN)
```

Fiduciary drives both packages as a client. It holds what a deployment gives it:

- a write-capable AgentGov governor;
- interlock's stage role, through the engines it builds;
- one interlock operator key.

It depends on their public surfaces only, and sections 6.4 and 7.6 list every call. A
requirement here that seems to need a private name is wrong. It MUST be redesigned around
the public surface, or listed in section 12 as an upstream change. It is never worked
around.

### Why the boundary is drawn here

AgentGov holds the record of money. Interlock holds the write path and the record of
effects. Fiduciary holds decisions about authority: who may act, within what, and who
approved an exception. Fusing it with either package would put the component that grants
authority inside the trust boundary of the record that has to judge it.

Kept apart, every act fiduciary takes lands as evidence in logs it does not control: the
ledger, the escrow chain, the ARC1 receipt log and the ILOK1 operator log. The audit bundle
(section 9) holds fiduciary's own log to them.

## Terms

| Term | Meaning |
|---|---|
| Principal | A person or office that holds authority and an Ed25519 key, named in the charter. |
| Charter | The deployment's root of authority: its principals, their keys and its quorums. Its digest is pinned in configuration. |
| Agent | Model-driven code acting for a principal. It is untrusted: it may be wrong, and an adversary may steer it through its inputs. |
| Mandate | A signed delegation from principals to one agent scope. It states what the agent may do, within what bounds, and how its escalations are decided. |
| Lineage | All versions of one mandate, identified by `mandate_id`. The versions are hash-linked. |
| Subject | The AgentGov scope a mandate governs. |
| Satellite | A scope created beside the subject on its behalf: `{scope}/recovery`, or `{scope}/ext-N`. |
| Derivation | A child mandate created below a parent without principals' approval. It is valid because it can only narrow its parent (section 5). |
| Ticket | A signed record of an escalation: the boundary the agent hit, the typed evidence, and the resolutions on offer. |
| Approval | One principal's signed decision on one subject: a ticket's resolution, a mandate, a revocation, or a charter. |
| Warrant | A resolution backed by enough valid approvals, or by a mandated rule, and ready to execute exactly once. |
| Executor key | The interlock operator key fiduciary uses to act on the outbox, under a warrant. |
| Service key | The key fiduciary signs its own log, tickets and derived mandates with. |
| Bundle | An offline-verifiable export of a lineage's authority and evidence. |

---

# 1. Thesis and lifecycles

## 1.1 Thesis

Interlock answers whether a plan's measured consequence satisfies a set of invariants.
AgentGov answers whether a scope may spend an amount. Neither says who chose those
invariants and limits, or on whose authority. Neither says what should happen when an agent
reaches one. Today all three answers are code and convention:

- **Checkers live in application code, by design.** `EscrowRuntime.from_config` builds
  everything from `interlock.toml` except the checkers, which "stay in code, as policy is
  reviewed".
  - Nothing records which review approved which checker set.
  - A receipt names its checkers by a configuration digest, and no one can recompute that
    digest from a document a principal signed.
- **Grants are unauthenticated.** `BudgetGuard.grant` records `approved_by` as a string it
  "cannot authenticate", and its module says so.
- **One operator key suffices.** One operator key signs an interlock operator action.
  Nothing requires two people for a large refund or a late compensation.
- **Overrides have no surface.** A refused plan is final (E1-4). ESCROW_SPEC says an
  override must carry a waiver, and no surface exists for one.

Fiduciary makes each of these an artifact:

- **Authority** becomes a signed mandate. It compiles deterministically into the checkers,
  sinks, windows and budgets that interlock and agentgov already enforce.
- **An exception** becomes a ticket that k of n principals approve. The ticket is bound to
  measured evidence, not to the agent's account of it.
- **Proof** becomes a bundle an auditor verifies offline from public keys.

Three claims, stated so they can be falsified:

1. **Nothing acts on a mandated scope without authority that verifies.** Every plan, spend,
   delivery, operator action and breaker reset on a mandated scope traces to a mandate
   version in force or to a warrant. The bundle verifier names anything that does not.
2. **Delegation only narrows.** Only its issuers' quorum can widen a mandate. A derived
   mandate admits no plan its parent would refuse, and aggregate bounds hold across all of a
   mandate's descendants.
3. **A warrant executes once, on the state its approvers saw, before it expires.**

## 1.2 Mandate lifecycle

```
                        ┌──────────┐
       drafted, signed  │ PROPOSED │  no scope, no engine
       by its author    └────┬─────┘
                             │ issuance quorum of approvals         (derived: child ⊑ parent,
                             ▼                                        no approvals)
                        ┌──────────┐
                        │  ISSUED  │  recorded in the FIDU1 log
                        └────┬─────┘
                             │ bind: delegate the envelope,        AgentGov: delegate
                             │ compile, build the engine
                        ┌────▼─────┐
             ┌──────────│  BOUND   │◀──────────┐
             │          └──┬────┬──┘           │ amend (issuance quorum): version n+1,
             │             │    │              │ rebound at the next plan boundary;
             │             │    └──────────────┘ rebase (derived, still ⊑ its parent)
             │ parent      │
             │ narrowed    │ revoke (revocation quorum), or the term ends
             │ below it    ▼
        ┌────▼──────┐  ┌───────────────────┐
        │ SUSPENDED │  │ REVOKED / EXPIRED │  AgentGov: every scope of the lineage
        └───────────┘  └───────────────────┘  tripped; engine closed  (terminal)
```

- **F1-1.** A mandate MUST NOT govern anything before it is `ISSUED`. Nothing it governs
  exists before it is `BOUND`: no scope is delegated and no engine is built for a proposal.
- **F1-2.** A version is immutable. An amendment is a new version, and its `prev` names its
  predecessor's digest.
  - The log accepts version n+1 only while version n is the lineage's head, so a lineage
    cannot fork in the log.
  - If two versions share one `prev` and both carry a quorum, the issuers have equivocated,
    and the bundle verifier names it (V3).
- **F1-3.** An amendment takes effect at a plan boundary. The plan in flight is adjudicated
  under the version it was admitted under, and its receipt's `policy_epoch` says which.
- **F1-4.** A derived mandate is in force only while it is ⊑ its parent's version in force
  (section 5). When its parent is amended, the service checks each descendant against the
  new version:
  - a descendant still ⊑ it is rebased: a `mandate.rebased` record, with no approvals;
  - a descendant no longer ⊑ it is suspended.
- **F1-5.** Revocation and expiry are terminal for the lineage and its descendants. Both
  take effect at an AgentGov trip, so interlock's existing rules stop what is in flight
  (section 5.5).

## 1.3 Escalation lifecycle

```
   boundary hit  ┌────────┐  ticket.raised: service-signed, typed evidence, options
   ─────────────▶│  OPEN  │──────────────────────────────────────────────┐
                 └─┬───┬──┘                                              │ a mandated
     approvals     │   │ deadline passes, or the quorum                  │ rule holds
     reach k for   │   │ becomes unreachable                             │ over the
     one option    │   ▼                                                 │ evidence
                   │  ┌───────────────────┐                              ▼
                   │  │ LAPSED / DECLINED │  nothing executes   ┌──────────────┐
                   │  └───────────────────┘  (terminal)         │  WARRANTED   │
                   ▼                                            │  (by rule)   │
            ┌───────────┐                                       └──────┬───────┘
            │ WARRANTED │──────────────────────────────────────────────┤
            └───────────┘                                              │
                                                                       │ execution.intent
                                                                 ┌─────▼─────┐
                       act on interlock and AgentGov under       │ EXECUTING │
                       the warrant's digest                      └──┬─────┬──┘
                                                 execution.applied  │     │ the state moved,
                                                              ┌─────▼──┐ ┌▼────────┐
                                                              │EXECUTED│ │ REFUSED │
                                                              └────────┘ └─────────┘

   A process killed in EXECUTING leaves an intent with no outcome. resolve() reads what
   the warrant's digest reached, and records APPLIED or ABANDONED (section 7.5).
```

- **F1-6.** Silence is refusal. A ticket that reaches its deadline executes nothing:
  - a held message stays held;
  - a quote expires;
  - a refused plan stays refused.
- **F1-7.** A ticket never changes a verdict: a refused plan stays refused (E1-4). The
  resolutions that move past a refusal create a new artifact instead, which is adjudicated
  on its own:
  - a repair proposal, submitted as a new plan and adjudicated from scratch; or
  - a new mandate version, under which a new plan is staged and verified.

---

# 2. Threat model

## 2.1 Parties and what each holds

| Party | Holds | Trusted for |
|---|---|---|
| Principals | Ed25519 keys, held locally or in a key service | Their own decisions. No single principal is trusted. k of them together are the authority. |
| Agent | A session handle (in process) or an MCP connection (out of process). Never a database credential, a governor, a signing key or an approval surface. | Nothing. |
| Fiduciary service | The service key, the executor key, the runtime records key, a write-capable governor, the stage role (through its engines), and the receipt log's signer | Liveness, and not acting without a warrant. Every act it takes is checked offline against its warrant, so a service that acts without one is detected, not trusted. |
| Interlock and AgentGov | What ESCROW_SPEC §5.3 assigns them | What ESCROW_SPEC and agentgov's `ARCHITECTURE.md` and `docs/RECEIPTS.md` claim, and no more. |
| Key services (KMS, HSM, Vault) | Principals' and the service's private keys | Signing only on an authenticated request. A key service compromised for a principal is that principal compromised. |
| Database owner | Direct write access to every table | Nothing. The verifiers name every edit made around the functions. |
| Auditor | The pinned charter digest and the public keys | Running the verifier, which needs no database and no network. |

## 2.2 Adversaries

- **A1. The agent.** It tries to widen its authority:
  - call a tool it was not given;
  - write a table, tenant or sink outside its bounds;
  - smuggle SQL into an argument;
  - raise its own budget, or sub-delegate more than it holds;
  - approve its own escalation, or replay an approval.

  It also tries to mislead principals by writing the prose a ticket shows them.
- **A2. A minority of principals.** Fewer than k collude to execute a resolution, or one
  principal tries to count twice.
- **A3. A compromised fiduciary service.** It holds every credential the service holds and
  runs arbitrary code.
- **A4. The database owner.** It edits, deletes, reorders or truncates rows: documents, log
  records, approvals, projections, and interlock's and AgentGov's tables.
- **A5. A replayer.** It presents a valid approval, ticket, warrant or mandate in a context
  it was not made for: another ticket, another resolution, another deployment, or a later
  state.
- **A6. A key-service adversary.** It answers a signing request with a signature from
  another key or version, or with something that is not a signature.
- **A7. Approval fatigue.** The agent, or whatever steers it, raises tickets until a tired
  principal approves one. MFA-fatigue attacks have shown that this works on people.
- **A8. A network adversary.** It sits between an out-of-process agent and the bridge, or
  between a principal's client and the service.

## 2.3 Assumptions

- **Cryptography.** Ed25519 (RFC 8032), SHA-256 and SHA-512 are secure. Ed25519 is verified
  with `S < L` and a canonical `R`, as agentgov's verifiers do.
- **Encoding.** The canonical encoding is RFC 8785 over agentgov's value domain (section
  3.1), so every party hashes the same bytes.
- **The ledger.** AgentGov's ledger verifies (`verify_integrity`). Its ordering of entries is
  the one clock every fiduciary claim about time is stated against (section 9.4). The
  service's instants come from the service's clock: they are checked against the ledger's,
  never trusted on their own.
- **Interlock's measurement** is as ESCROW_SPEC states, including the requirements it lists
  as partial and unimplemented. Fiduciary bounds what interlock measures. It does not repair
  what interlock cannot see:
  - an unobserved table;
  - a cascade outside the observed set;
  - the external effect of a delivered request.

## 2.4 Guarantees

| # | Guarantee | Prevented by | Detected by | Residual |
|---|---|---|---|---|
| G1 | **No ambient authority.** Every plan, ledger entry, delivery, operator action and breaker reset in a mandated lineage's footprint traces to a mandate version in force or to a warrant. | The agent holds no credential (§8.4). The compiled engine is the bridge's only write path. | `verify-bundle` V7 (completeness) | A1, when the bridge is in process and the agent runs code (§8.4). Interlock operators and governors outside fiduciary can still act: their acts are named, not prevented. |
| G2 | **No unmandated checker weakening.** A plan of a mandated scope is admitted only by an engine that runs at least the compiled checker set of the version in force. | Fiduciary builds the engine from `compile()` alone | V4, per receipt | Until U-1, V4 checks the binding checker's configuration exactly and the others by name. |
| G3 | **Monotone delegation.** A derived mandate admits no plan, spend, request or escalation resolution that its parent would refuse. Windows and envelopes bound the whole subtree. | `refines()` at derivation and at rebase; AgentGov's delegation invariant | V3 | None known. §5.6 states what is proven, and how. |
| G4 | **Quorum.** An authority-granting resolution executes only with one of two bases: k valid approvals of exactly that resolution from k distinct roster principals, or a mandated rule whose predicate holds over the ticket's typed evidence. | The service forms warrants only this way | V8 | A3 can execute without a warrant. V7 and V8 detect it; nothing prevents it (the G1 residual). |
| G5 | **Once, on the approved state, before expiry.** | Two-phase execution; interlock's head checks; AgentGov's idempotency keys | V8 | Where Interlock lacks U-4, an outbox action can apply at a head that moved between fiduciary's check and the operator's own read; V8 names it. With U-4 the operator refuses it before signing anything. |
| G6 | **Tamper evidence.** Any edit, deletion, reordering, truncation or fork is detected offline, in fiduciary's log or documents, or in the interlock and AgentGov evidence they name. | — | V1 to V12 | The log's genesis, as with every self-hosted log (E3-5). The ledger anchors bound everything after it. |
| G7 | **Revocation stops the lineage.** After a revocation's trip is in the ledger, no plan of the lineage commits, and no message of it is delivered. | AgentGov's latching breaker; interlock E3-8, under which a halted scope does not commit; relays holding a halted scope's messages | V11 | A plan whose stage opened before the trip is reported as in flight, and does not commit. |
| G8 | **What you see is what you sign.** A principal's approval covers the digest of the exact bytes their client rendered. A ticket's summary is rendered from typed evidence, and the agent's own text is quarantined. | The principal client rules (§7.3) | V8, through the resolution digest | A principal who signs without reading. |

- **F2-1.** Every guarantee is a claim about evidence. A verifier holding the pinned charter
  digest and the public keys can check it. A property that can only be stated about a
  running process is not one of these guarantees.
- **F2-2.** A compromised service is held to account, not trusted.
  - Every act it takes on interlock or AgentGov MUST carry the digest of the warrant or the
    mandate version it acts under.
  - That digest MUST sit in a field that the system acted on signs or hashes (section 7.6).
  - An act without one is ambient authority, and the bundle verifier names it.

## 2.5 Non-guarantees

- **k or more colluding principals** are the authority. Their acts are recorded and
  attributable, never prevented.
- **Intent alignment.** Fiduciary bounds consequences, not purposes. It admits a plan that
  is within its mandate but wrong for the business, as interlock admits a correct but
  unwanted plan that is within its checkers.
- **Unescrowed tools.** A passthrough tool (§4.3) is metered and rate-bounded. Any side
  effects it has are not measured. A mandate that lists one trusts its binding's
  declaration that it is read-only.
- **Liveness under A3.** A compromised service can refuse to raise, execute or record
  anything.
- **Privacy from principals.** A ticket shows principals the evidence they decide on,
  including tenant identifiers and amounts. Principals are trusted readers.
- **What a model did with what it read** *(added in 1.16.0)*. A session's provenance labels
  (F8-13) say what the agent had been shown before a plan, not what it made of it: a plan
  after an untrusted email is held whether or not the email had anything to do with it.
  *(Amended in 1.19.0:* what leaves after a read is judged by exact values, F8-14: a
  paraphrase of what was read is not seen either.) The labels are what the bindings, the
  SDK's `trust` and `confidentiality`, and its
  `read` say; Fiduciary trusts those declarations as it trusts a passthrough binding's.
  A read nothing labels (a tool marked `system` that returns a stranger's text, a document
  the agent's own framework fetched) is not seen, and V13 cannot see it either. A refusal
  in the deployment's own process (`fiduciary.sdk`) is raised to the caller, never held as
  a ticket.

---

# 3. FIDU1: framing

## 3.1 Value domain

FIDU1 documents are JSON values in ARC1's canonical domain. They are encoded with
`agentgov.receipts.canonical_bytes` and decoded with `loads_strict`.

| Kind | Form |
|---|---|
| JSON values | Strings, which must be valid Unicode; integers within `±(2**53 − 1)`; `true`, `false` and `null`; arrays; objects whose keys sort by UTF-16 code units. **No floats.** |
| Hashes | 64 lowercase hex characters |
| Key ids | 16 lowercase hex characters |
| Public keys | `ed25519:` followed by 64 lowercase hex characters |
| Signatures | 128 lowercase hex characters |
| Instants | `YYYY-MM-DDTHH:MM:SS.ffffffZ`, in UTC |
| Money | A decimal string with exactly eight places (`"12.50000000"`), AgentGov's quantum |
| Fractions and thresholds | A decimal string with at most six places (`"0.3"`, `"0.25"`), never a float |
| Identifiers | Canonical UUID strings |
| Names | `[a-z][a-z0-9_.-]{0,63}` |
| Scope ids | As AgentGov accepts them |
| Text | 1 to 512 characters, with no control characters |
| Sets | Arrays sorted ascending by UTF-16 code units, with no duplicates. A set out of order is malformed, never re-sorted. |

- **F3-1.** Decoding is strict, as ARC1's is. A document has exactly the fields its type
  names, and each has the right type. Every set is sorted and free of duplicates, and the
  fields agree with each other. An unknown field is an error: a verifier that tolerated one
  would be signing off on content it never read.

## 3.2 Envelope and signing input

Every FIDU1 document is one JSON object:

```json
{"v": "FIDU1", "type": "<type>", "...": "...",
 "sig": {"alg": "ed25519", "key_id": "<16 hex>", "signature": "<128 hex>"}}
```

The signature covers two things: the type's domain, and the SHA-512 of the document's
canonical bytes with `sig` reduced to `{"alg", "key_id"}`.

```
signing_input(doc) = DOMAIN[doc.type]
                   ‖ SHA-512( canonical_bytes( doc with sig := {"alg": …, "key_id": …} ) )
```

This is ARC1 1.2's version 2 construction (in agentgov, `schema._signing_input` with
`version=2`), reproduced over FIDU1's own domains. Fiduciary reproduces it rather than
calling it, because it depends on no private name.

- **F3-2.** FIDU1 has exactly one signature construction for each type of key. There is no
  whole-document mode and no `sv` field, so no signature can be downgraded to a construction
  a key service limits. The domain carries the version. *(Amended in 1.17.0:* a principal's
  key may be a passkey's, `webauthn-es256:<128 hex>`, the P-256 point of a WebAuthn
  credential (Touch ID, Face ID, Windows Hello, a security key), with its relying party and
  admitted origins beside it in the charter (F4-1a). The construction that verifies a
  signature is the one its signer's pinned key requires, never the one `sig.alg` claims: a
  signature claiming another is refused, so there is still nothing to downgrade to. A
  passkey signs the document's signing input as its WebAuthn challenge, and the signature
  carries `authenticator_data`, `client_data_json` and the DER signature. It verifies when
  `clientDataJSON` is a JSON object with `type` `webauthn.get`, the challenge equal to the
  signing input in base64url, an origin the charter admits, and no cross-origin frame; when
  `authenticatorData` begins with SHA-256 of the relying party's id and its flags say the
  user was present (UP) and verified (UV); and when the P-256 signature verifies over
  `authenticatorData ‖ SHA-256(clientDataJSON)`. The counter is not checked: synced
  passkeys report zero. One touch may sign several documents (a batch): each document's
  signing input is a leaf of a Merkle tree, `SHA-256(00 ‖ input)`, a node is
  `SHA-256(01 ‖ left ‖ right)`, an odd last node is carried up a level as it is, and the
  challenge is `FIDU1/webauthn-batch/v1\n` followed by the root. Each document's signature
  then carries `batch`, its path to the root: 1 to 8 steps, each `l` or `r` (the side the
  sibling is on) and the sibling's 64 hex. It is not part of the signing input: a path that
  is not the document's leads to another root, and the challenge no longer matches. No FIDU1
  signing input begins as a batch's challenge does. Golden vectors:
  `vectors/fidu1/webauthn.json`, 22 cases, 8 of them batches, held in Python and in the
  browser's checks alike.)
- **F3-3.** Every signature is Ed25519, or (1.17.0, F3-2) a principal's passkey's. A
  document whose `sig.alg` is anything else is malformed. HMAC is refused outright, because whoever verifies an HMAC holds the secret and
  can forge it:
  - an HMAC approval proves nothing to anyone else;
  - a quorum of HMAC approvals checked by one service is a quorum of one.
- **F3-4.** A verifier MUST check a signature under the full public key that the charter or
  a log record pins for the signer. It MUST NOT accept a key on the document's say-so.
  `key_id` is a lookup hint, not an identity (F7-5). It is agentgov's
  `SHA-256("ARC1/ed25519/v1\n" ‖ key)[:16]`.

## 3.3 Digests and references

```
digest(doc) = SHA-256( canonical_bytes(doc) )      # the whole document, signature included
```

Every reference between documents, records, tickets, approvals and warrants is a digest.
Ed25519 signing is deterministic, but a signer can still produce two valid signatures over
one body by choosing its own nonces. One approval can therefore have two digests. That is
why authority is counted by principal, never by digest (F7-5).

## 3.4 Domains

| Type | Domain (prefix of the signing input) | Signed by |
|---|---|---|
| `charter` | `FIDU1/charter/v1\n` | its author, one of its principals |
| `mandate` | `FIDU1/mandate/v1\n` | its author: a principal (issued) or the service (derived) |
| `tool` | `FIDU1/tool/v1\n` | its author: the developer's key, or a principal's |
| `ticket` | `FIDU1/ticket/v1\n` | the service |
| `approval` | `FIDU1/approval/v1\n` | one principal |
| `warrant` | `FIDU1/warrant/v1\n` | the service |
| `record` | `FIDU1/record/v1\n` | the service |
| `bundle` | `FIDU1/bundle/v1\n` | the exporter, with the service key (required in 1.11.0) |
| `conformance` | `FIDU1/conformance/v1\n` | whoever runs `fiduciary conform`, with their own key (added in 1.22.0, §10.11) |
| `outcome-statement` | `FIDU1/outcome-statement/v1\n` | the buyer that runs `fiduciary meter run`, with their own key (added in 1.23.0, §10.13) |
| `countersignature` | `FIDU1/countersignature/v1\n` | an auditor, a vendor or a buyer, each with their own key (added in 1.23.0, §10.13) |
| `proof-verdict` | `FIDU1/proof-verdict/v1\n` | whoever runs `fiduciary proof verify`, with their own key (added in 1.23.0, §10.14) |

- **F3-5.** No FIDU1 domain is a prefix of another, and none begins with `ARC1/` or
  `ILOK1/`. A FIDU1 signature therefore never verifies as an ARC1 or ILOK1 signature, and
  the reverse also holds.
- **F3-6.** Every domain is at most 32 bytes. Every signing input is therefore at most 96
  bytes, whatever the document's size. The longest domain today,
  `FIDU1/outcome-statement/v1\n` (27 bytes), gives a 91-byte input (amended in 1.23.0; before
  it, `FIDU1/conformance/v1\n` and 85 bytes, amended in 1.22.0; before that,
  `FIDU1/approval/v1\n` and 82 bytes).

## 3.5 Key services and the 4,096-byte limit

AWS KMS signs Ed25519 in one mode only, `ED25519_SHA_512` over a `RAW` message of at most
4096 bytes (`agentgov.receipts.kms_aws`). Its other mode, `ED25519_PH_SHA_512`, is
Ed25519ph, whose signatures do not verify as Ed25519.

- **F3-7.** `AwsKmsSigner`, `HttpRemoteSigner` and `Ed25519Signer` MUST each be able to
  produce every FIDU1 signature. F3-6 guarantees this, since the message is at most 96
  bytes. Mandates, tickets and bundles of any size can all be signed, and so can quorum
  approvals from principals whose keys live only in KMS.
- **F3-8.** A signer is used only through agentgov's `Signer` protocol (`alg`, `key_id`,
  `sign`, `public_key`), or as an `AsyncSigner` through `as_async`. A signature from a
  remote signer is verified twice before it is recorded:
  - `RemoteSigner` verifies it under its pinned key before returning it;
  - fiduciary verifies it again, under the key the charter pins.
- **F3-9.** The limit does not stop at FIDU1. Fiduciary also writes ILOK1 records:
  - the executor's operator intents and outcomes;
  - its guard's quotes and grants.

  Interlock signs ILOK1 records whole: `ILOK1/record/v1\n` followed by the canonical record.
  Measured on interlock 1.0.2 by `scripts/ilok1_sizes.py`, from records interlock's own
  `Operator` writes under a `FIDU1 warrant <digest>` reason on the test deployment (stripe's
  `charges.capture` compensated by `refunds.create`, an operator named by its key id).
  `--check` holds this table to the script, and the tests run it:

  | ILOK1 record | Bytes signed, first item | Each further item | Fits in 4096 |
  |---|---|---|---|
  | `operator.intent`, `release` or `cancel` | 573 | 125 per target | 29 targets |
  | `operator.intent`, `compensate` | 854 | 403 per target | 9 targets |
  | `operator.applied` | 595 | 152 per row | 24 rows |

  The sizes grow with the names a deployment uses: the operator's, and each sink's and
  operation's. The bound of 8 targets below leaves a compensation one target of room for them.

  A cancel also cancels everything that waits for its target, so the number of rows an
  applied record names is not bounded by its targets. Through AWS KMS an action can sign its
  intent and act, and then fail to sign its outcome. Its intent is left unresolved, and
  `resolve()` cannot record the outcome either. So:
  - Where the installed Interlock signs ILOK1 records whole (before U-2), fiduciary MUST
    refuse to start with an `AwsKmsSigner` as its executor key or its runtime records key.
    Where it signs them at signature version 2 (U-2: the record's SHA-512, under 100 bytes
    whatever the record's size), it accepts one, and the log signs at version 2.
  - It MUST split outbox actions into intents of at most 8 targets, with any key and any
    Interlock: an execution's steps are part of its intent, which replay recomputes, so
    they never depend on the Interlock installed.

  *(Amended in 1.0.0: before, an AWS KMS key was refused whatever the Interlock.)*

---

# 4. Documents

The field names, types and constraints below are normative. The examples are illustrative.

## 4.1 Charter

The charter is the deployment's root of authority. Configuration pins the digest of
version 1, as interlock's configuration pins `[operators.keys]`.

```json
{
  "v": "FIDU1", "type": "charter",
  "charter_id": "6f1c0c8e-3c1f-4f0e-9a51-2b8a7f0d9e11",
  "version": 1,
  "prev": null,
  "deployment": {"ledger": "<entry_hash of AgentGov entry 1>", "label": "acme-prod"},
  "principals": [
    {"name": "cfo",      "key": "ed25519:<64 hex>"},
    {"name": "head-ops", "key": "ed25519:<64 hex>"},
    {"name": "security", "key": "ed25519:<64 hex>"}
  ],
  "quorums": {"charter": 3, "issue": 2, "revoke": 1},
  "break_glass": ["<interlock operator key id>"],
  "issued_at": "2026-10-18T09:00:00.000000Z",
  "sig": {"alg": "ed25519", "key_id": "…", "signature": "…"}
}
```

- **F4-1.** `principals` is sorted by name. Names are unique, and so are keys: one key under
  two names would let its holder count twice (F7-5).
- **F4-1a.** *Added in 1.17.0.* A principal whose `key` is a passkey's carries `webauthn`:
  `rp_id` (a host name, never an address), `origins` (sorted, 1 to 16: `https://` on the
  relying party or a subdomain, or `http://localhost[:port]`; `http://localhost:*` admits
  every port of it, and with it any page on a local port may ask the passkey to sign), and
  `credential` (its credential id, which the console asks the browser for; no part of
  verification). Only a passkey's key has it, so every charter before it keeps its digest.
  A charter version that makes a principal's key a passkey is signed by that passkey (a
  charter is signed by one of its own principals) and approved as any version is
  (`fiduciary passkey add`, or the console). The servers `fiduciary protect` wraps under one
  root share one owner (F8-7c), so its passkey is registered on all of them at once: one
  batch (F3-2), one touch.
- **F4-2.** `deployment.ledger` is the hash of AgentGov entry 1: the same value agentgov's
  published ledger checkpoints name (`agentgov-ledger:<hash>`). Every document under the
  charter is bound to that ledger through it. A charter, mandate, ticket or approval from
  another deployment therefore does not verify here (A5).
- **F4-3.** How a version comes into force:
  - Version 1 is in force when configuration pins its digest and approvals over it are
    recorded from `quorums.charter` of its own principals.
  - Version n+1 is in force once approvals are recorded from `quorums.charter` of version
    n's principals.
  - A principal's key is rotated, and a principal added or removed, only by a new version.
- **F4-4.** `1 ≤ revoke ≤ issue ≤ charter ≤ len(principals)`. An act that reduces authority
  never needs more approvals than one that grants it (F7-8).
- **F4-5.** A principal's key can be suspended faster than a new version can be adopted.
  - Approvals from `quorums.revoke` principals over a `suspension` subject (§4.5) stop that
    key counting from the record that suspends it.
  - Suspension reduces authority, so it needs only the revocation quorum.
  - It can delay escalations, which is a cost to liveness. It cannot grant anything.
- **F4-6.** `break_glass` lists the interlock operator keys that act outside fiduciary on
  purpose: a human operator's emergency key. Their acts on a lineage are still ambient
  authority, and V7 labels them as break-glass instead of as unexplained.

## 4.2 Mandate

```json
{
  "v": "FIDU1", "type": "mandate",
  "mandate_id": "2d0b5f7e-8a43-4c2b-b1a4-0c4e2f9a7d31",
  "version": 3,
  "prev": "<digest of version 2>",
  "charter": {"charter_id": "6f1c…", "version": 1, "digest": "<hash>"},
  "parent": null,
  "issuance": "quorum",
  "subject": {"scope": "support-agent", "funded_from": "support",
              "label": "Tier-1 support refunds"},
  "term": {"not_before": "2026-10-18T00:00:00.000000Z",
           "not_after": "2027-01-01T00:00:00.000000Z"},
  "roster": {
    "principals": ["cfo", "head-ops", "security"],
    "quorums": {"amend": 2, "revoke": 1, "reduce": 1, "grant": 2, "reset": 2,
                "reset_safety": 3, "release": 1, "requeue": 1, "compensate": 1,
                "compensate_late": 2, "accept_repair": 1}
  },
  "budget": {"envelope": "250.00000000", "per_call": "0.50000000",
             "models": ["claude-opus-5-5", "claude-sonnet-5-5"], "max_output_tokens": 4096},
  "governance": {
    "max_calls": 60, "seconds": 60, "fleet_velocity": true,
    "cognitive": {"max_identical_repeats": 3, "similarity_threshold": "0.7",
                  "max_similar_streak": 3, "result_similarity_threshold": "0.3",
                  "max_cycle_period": 4, "min_cycle_repeats": 3,
                  "min_novelty_ratio": "0.02", "exempt_tools": []}
  },
  "data": {
    "tables": {"orders": ["update"], "refunds": ["insert"]},
    "tenants": "*",
    "declared_tenants": true,
    "max_rows": 20,
    "max_tenants": 1,
    "drawdown": [{"table": "orders", "column": "total", "per": "tenant", "max_drop": "0.3"}],
    "stated_footprint": {"tolerance": "2", "blocking": false},
    "agreements": [{"sink": "stripe", "operation": "refunds.create", "field": "amount",
                    "table": "refunds", "column": "amount", "measure": "inserted",
                    "key": null}],
    "facts": []
  },
  "outbound": {
    "sinks": {"stripe": {"operations": ["refunds.create"], "max_attempts": 10,
                         "not_after_seconds": 900, "max_payload_bytes": 16384}},
    "max_per_plan": 5,
    "per_sink": {"stripe": 5},
    "caps": [{"sink": "stripe", "operation": "refunds.create", "field": "amount",
              "maximum": {"usd": "200.00"}, "per": "request", "currency_field": "currency"}],
    "recipients": [],
    "tenants": {"max_tenants": 1, "require_tenant": true, "fields": {}}
  },
  "windows": [
    {"name": "refund_dollars",
     "measure": {"kind": "request_sum", "sink": "stripe", "operation": "refunds.create",
                 "field": "amount"},
     "span_seconds": 86400, "limit": "2000", "per": "lineage"}
  ],
  "tools": {"statements": "bound",
            "bindings": [{"name": "lookup_order", "digest": "<hash>"},
                         {"name": "refund_order", "digest": "<hash>"}]},
  "recovery": {"reserve": "5.00000000", "step_estimate": "0.50000000", "max_steps": 4,
               "directives": [{"id": "stop-retrying", "sha256": "<hash>",
                               "answers": ["thrashing"]}],
               "revoke_on": ["runaway", "thrashing"], "revocable": null,
               "token_ceiling": 2048, "guidance": true, "channel": "system",
               "funding": null},
  "extension": {"max_grant": "50.00000000", "max_total": "150.00000000",
                "margin": "0.25", "ttl_seconds": 3600,
                "auto": {"max_grant": "5.00000000", "max_total": "15.00000000"}},
  "escalation": {"max_open": 5, "ttl_seconds": 86400,
                 "auto": [{"id": "trim-refused", "class": "refused",
                           "resolution": "accept_repair",
                           "when": {"exhaustive": true, "max_dropped": 1}}]},
  "delegation": {"max_depth": 1, "max_children": 4, "envelope": "50.00000000"},
  "issued_at": "2026-10-18T09:30:00.000000Z",
  "sig": {"alg": "ed25519", "key_id": "…", "signature": "…"}
}
```

- **F4-7.** `issuance` is one of two values:
  - `"quorum"`: signed by a principal, and established by approvals. A root needs
    `charter.quorums.issue` approvals; a child needs its parent's `roster.quorums.amend`.
    Either may also be established by an `amend` warrant (§7.6).
  - `"derived"`: signed by the service, and established by `refines(self, parent) = ∅`
    (section 5).
- **F4-8.** A root mandate (`parent = null`) is always `"quorum"`, and its
  `subject.funded_from` is a scope the charter's principals control. A child's
  `subject.funded_from` equals its parent's `subject.scope`.
- **F4-9.** Constraints on the roster:
  - `roster.principals` ⊆ the charter's principals.
  - Every quorum is between 1 and the roster's size.
  - `quorums.reduce` (cancel, decline, reject) ≤ `quorums.revoke` ≤ every granting quorum.
  - For a root, `quorums.amend` ≥ the charter's `quorums.issue`. A root's roster cannot
    widen the root with fewer approvals than issued it.
- **F4-10.** `windows[].per` is `"lineage"` or `"tenant"`. There is no `"scope"`. A
  per-scope window would count each derived child and each satellite separately, which is
  exactly the split section 5.3 forbids.
- **F4-11.** `tools.statements` takes two values:
  - `"bound"` admits only statements a pinned tool binding carries (§6.3,
    `bound_statements`);
  - `"any"` admits statements the agent authors, adjudicated by the checkers as interlock
    does today.

  *Amended in 1.14.0:* under `"any"`, code in the deployment's own process may build a
  plan (`fiduciary.sdk`, `@gov.tool`): the plan names itself `fiduciary sdk <tool>
  <digest>` on the escrow chain, the digest being the first 16 hex of the SHA-256 of the
  tool's source. It is judged by the version's checks as every plan is. Such a plan is
  explained by the mandate (V7), and the verifier says so in a note naming each tool and
  its digest. No principal reviewed that code, as one reviews a pinned binding, so `"bound"`
  remains the stronger setting.
- **F4-12.** The canonical document is at most 65,536 bytes. The bound caps parsing work.
  It is not a signing constraint (F3-6).
- **F4-12a.** *Amended in 1.4.0.* A mandate may use seven members that 1.4.0 adds. Each is
  **written only when it is used**, so a mandate written without them keeps its bytes and
  its digest, and writing one with its default value is malformed:
  - `budgets.<unit>`: a budget in a unit other than the model spend's, conserved in an
    AgentGov ledger of that unit (AgentGov `docs/LEDGER_FORMAT.md` §3.8): `places` (0 to
    8), `envelope`, `per_plan` and `measure`, a window's measure. `usd` is refused: model
    spend is `budget`'s.
  - `data.partitions.<dimension>`: a dimension beside the tenant that plans are confined
    in (`max`, `declared`); `tenant` is refused, since it is `max_tenants`'.
  - `data.drawdown[].max_rise`: a bound on a rise as well as a fall; `max_drop` may then be
    null. `per` may also be `partition:<dimension>`.
  - `data.receipt_tenants`: `"declared"`, for receipts that name only the tenants a plan
    declares and count the others (ARC1 1.3 `summary.other_tenants`).
  - `outbound.caps[].unit_field`: a cap per unit, read at that payload field, in place of
    `currency_field`.
  - `data.agreements[].also`: the sink's other operations whose requests the rule holds
    too, a set that names neither none nor the rule's own `operation`. One quantity that
    travels by more than one call of a sink (an order, and the same order on a held
    operation) is then held to its rows whichever call carries it.
  - `outbound.recipients[].sealed` and `.openings`: a sealed map of tenant domains. A root
    holds one SHA-256, the root of a Merkle tree over every tenant's entry (each leaf
    salted, `fiduciary.sealing`), and grants nothing from it. A child names its own entry
    in `tenant_domains` and opens it under its parent's seal in `openings` (a salt and the
    sibling hashes). No mandate names another tenant's entry.
- **F4-12b.** *Added in 1.5.0.* Three more members, each written only when used and
  malformed when empty, and one more operation:
  - `data.tables.<table>` may allow `apply`: an effect in a plan-bound substrate's own
    statement language (a Kubernetes manifest or patch, a Terraform input). What it does
    is judged on the measured diff, so a deletion it measures still needs `delete`.
  - `data.sensors[]`: `{sensor, keys}`, an analyzer whose clean result, signed by one of
    `keys` (Ed25519 public keys only: a mandate is a public document) and bound to the
    measured diff's hash, every plan needs before it commits. Sorted by `sensor`.
  - `data.checkers[]`: `{module, version, digest, checker, config}`, one checker of a
    pinned checker pack (F4-16a), with its configuration, a JSON object.
  - `data.acknowledge_unknown`: `<table>.<column>` names whose values a plan-bound
    substrate knows only after the apply, accepted unmeasured. Without one, such a value
    refuses the plan (`TruncationGuard`).

  A child keeps every parent sensor, signed by a subset of the parent's keys; every parent
  checker, as pinned; and acknowledges no value its parent does not.
- **F4-12d.** *Added in 1.15.0.* A coding session (interlock 1.7.0) is a stage on the
  deployment's Git branch that lasts as long as an agent's work: a worktree with its HEAD
  detached at the branch's head. When it ends, everything it changed is one plan, judged by
  the lineage's version bound at that moment, recorded on the lineage's escrow chain as any
  plan is, and committed on the session's base or refused (the session then keeps its
  worktree). Its plan names no tool binding, so a lineage admits it only under
  `tools.statements` `"any"` (F4-11), and V7 explains it there and lists it. The
  promotion's own receipt (`ILPR1`: input and output trees, the command log's digest, each
  command's exit code and sandbox profile digest, the diff and verdict hashes and the
  commit) is signed with the deployment's receipts key and kept with the session; the
  bundle carries the plan, not the commands. `fiduciary init --claude-code` writes such a
  deployment, and the Claude Code hooks that open, check and promote a session
  (`fiduciary hook claude-code`).

- **F4-12c.** *Added in 1.14.0.* Two choices a mandate may make, each leaving every
  mandate written before as it was:
  - `enforcement`: `"shadow"`, written only when shadow (writing `"enforce"` is
    malformed). Under a shadow version every plan is staged, measured and judged against
    its bounds, and commits; a bound it breaks is recorded on the verdict as observed
    (interlock 1.6.0's `observe_only`), named on the escrow chain, and not refused. The
    check that a plan is the mandate's own (`fiduciary_mandate`) still refuses. The agent
    is not told what was only observed. Enforcement begins with the version that leaves the
    member out. A child of an enforced parent is enforced (§5.3).
  - `data.kinds` and `data.max_changes` in place of `data.tables` and `data.max_rows`: the
    same bounds in words for every system (a directory's path classes, a cluster's kinds,
    an API's resource types). A mandate written in them compiles to interlock's checkers
    under the same names (`kind_allowlist`, `change_limit`,
    `partition_isolation:<dimension>`, `value_guard:<kind>.<field>`); one written in SQL's
    compiles to the names it always has. A mandate is written in one or the other, never a
    mix. `fiduciary init` writes a mandate for a system that is not a database in these
    words.
- **F4-12e.** *Added in 1.16.0.* `provenance`: what a plan may do after its session read
  something (F8-13). Written only when used, so every mandate written before keeps its
  bytes and its digest.

  ```json
  "provenance": {"untrusted": {"kinds": ["refunds"], "sinks": ["stripe"]},
                 "egress": {"secret": ["vault"]},
                 "rule_of_two": false, "on": "hold"}
  ```

  - `untrusted.kinds` and `untrusted.sinks`: after input labeled `untrusted`, a plan that
    changes one of these kinds (a table, a path class, a resource type) or sends to one of
    these sinks needs the principals (`*` stands for any).
  - `egress.<label>`: after data labeled `secret`, `partition:<dimension>=<value>`, or any
    partition label (`partition:*`), a plan may send only to these sinks.
  - `rule_of_two`: a session may have read untrusted input, read sensitive data (`secret`
    or a partition label), and changed or sent something, any two of the three. A plan that
    would make it all three needs the principals.
  - `on`: `hold` raises a `provenance` ticket (§7.1) whose proposal is the same plan with
    the label `cleared`; `refuse` refuses the plan and raises nothing.

  It compiles to interlock's `ProvenanceGate` (§6.2; interlock 1.8.0, ESCROW_SPEC §4.9).

  *Amended in 1.19.0:* `egress` may clear sinks for `private`, which counts as sensitive for
  the rule of two (interlock 1.11.0); and three members say what may leave a session (F8-14),
  each written only when set, so a block that sets none keeps its 1.16.0 bytes:

  ```json
  "destinations": {"hosts": ["*.acme.example"], "emails": ["acme.example"],
                   "repositories": ["acme/*"]},
  "values": true,
  "budget": {"records_read": 5000, "bytes_sent": 65536, "per": "turn"}
  ```

  - `destinations`: after sensitive data (`secret`, `private` or a partition label), a send
    may go only to these: `hosts` for a URL, `emails` (domains) for a recipient,
    `repositories` (the private ones; any other counts as public). `*` admits any;
    `*.example.com` every name under it; `owner/*` every repository of `owner`. A kind with
    no list is not limited; an empty object is refused.
  - `values`: written only as `true`. An exact value the session read as `secret` or
    `private` may not leave (F8-14).
  - `budget`: at most `records_read` records read and `bytes_sent` bytes sent (either may be
    `null`, not both) per `turn` or per `session`.

## 4.3 Tool binding

A tool binding is what the agent may call, as a principal reviews it. The agent supplies
parameters only; the statements are the developer's.

```json
{
  "v": "FIDU1", "type": "tool",
  "name": "refund_order",
  "description": "Refund part or all of one order.",
  "input": {"type": "object", "additionalProperties": false,
            "required": ["amount", "order_id", "payment_intent"],
            "properties": {
              "order_id": {"type": "integer", "minimum": 1},
              "amount": {"type": "string", "pattern": "^[0-9]{1,6}\\.[0-9]{2}$"},
              "payment_intent": {"type": "string", "pattern": "^pi_[A-Za-z0-9]{8,64}$"}}},
  "kind": "plan",
  "tenant": "session",
  "effects": [
    {"id": "debit", "kind": "update", "table": "orders",
     "statement": "UPDATE orders SET total = total - :amount WHERE id = :order_id AND tenant = :tenant",
     "parameters": {"amount": "$.amount", "order_id": "$.order_id", "tenant": "$session.tenant"},
     "stated_rows": 1, "after": []},
    {"id": "record", "kind": "insert", "table": "refunds", "after": ["debit"],
     "statement": "INSERT INTO refunds (order_id, tenant, amount) VALUES (:order_id, :tenant, :amount)",
     "parameters": {"order_id": "$.order_id", "tenant": "$session.tenant", "amount": "$.amount"},
     "stated_rows": 1}
  ],
  "requests": [
    {"id": "stripe-refund", "after": ["record"], "sink": "stripe",
     "operation": "refunds.create",
     "payload": {"payment_intent": "$.payment_intent", "amount": "$.amount", "currency": "usd"},
     "compensation": null}
  ],
  "price": "0.00000000",
  "sig": {"alg": "ed25519", "key_id": "…", "signature": "…"}
}
```

- **F4-13.** `input` uses the JSON Schema subset that interlock's sink schemas use.
  Arguments are validated against it before anything is built, and an argument outside it
  refuses the call. That includes:
  - an unknown property;
  - a float;
  - a string that fails its pattern;
  - an integer outside its range.
- **F4-14.** Parameters are bound only from validated arguments (`$.<name>`) and from the
  session (`$session.tenant`, `$session.trajectory`).
  - The agent never supplies a statement, a table, a sink, an operation, or a tenant the
    session does not already hold.
  - A statement names its parameters as its substrate's driver binds them: `:name` for
    SQLite, `%(name)s` for psycopg on PostgreSQL. A statement uses one style, never both, and
    never a positional `?`. A binding is therefore written for one database.
  - *Amended in 1.5.0.* An effect's `kind` may be `apply`: its statement is in a
    plan-bound substrate's own language (`scale deployments :namespace :name :replicas`,
    `set 'nodes' :value`), with `:name` parameters, and the substrate vets it.
  - *Amended in 1.6.0.* An effect may declare its undo, `compensation`: a statement in its
    substrate's own language that puts the write back (a FHIR server's `void <table>` for a
    create, `restore <table>` for a patch). A substrate that cannot roll back requires one
    of every effect (Interlock's `requires_compensation`), and holds it to the verb. The
    plan carries it as the effect's compensation, its idempotency key the binding's digest
    and the effect's id. A predicted statement's template literal names its parameters
    after it (`create med_orders '<template>' :bed :drug`), so the placeholders outside
    its literals are still exactly the binding's parameters. Written only when set.
  - *Amended in 1.6.0.* A plan admitted and written whose writes did not stand (a
    read-back that was not the prediction, a write that failed part way) is put back from
    its undo by the substrate; the call is refused, the agent told what was put back in
    counts, never values, and the operator's view of the stage (its diff and verdict) is
    shown to the engine's observers. Its receipt's outcome is `compensated` (ARC1 1.4).
  - `tenant: "session"` stamps every effect's `tenant_id` with the session's tenant. With
    `data.declared_tenants`, that refuses a row of any other tenant
    (`TenantIsolation(declared=True)`).
- **F4-15.** `kind: "passthrough"` binds a tool that fiduciary does not escrow, such as a
  read-only lookup or an upstream MCP tool.
  - It is metered at its `price`, through AgentGov.
  - It is counted by the cognitive breaker, and bounded by the governance velocity.
  - It carries no `effects` or `requests`. Section 2.5 states its limit.
- **F4-16.** The mandate pins each binding's digest. Changing a tool's statement or schema
  changes its digest, and the session refuses the binding until a mandate version pins the
  new digest. A code change to a tool is a change of authority, so it goes through the same
  quorum.
- **F4-16c.** *Added in 1.17.0.* Three more members, each written only when used:
  - `numbers`: the arguments the tool takes as JSON numbers, by path (`price`,
    `lines[].qty`). Each is held in `input` as a string with the decimal pattern, so no float
    is hashed or signed; an agent is shown it as a number, its number is recorded as its
    decimal string, and the tool is sent the number.
  - `pin`: for a tool an MCP server lists, the SHA-256 of its whole definition as listed
    (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, JSON with
    sorted keys; `fiduciary.protect.pin_of`). A proxy withholds the tool while the server
    lists anything else (F8-7a).
  - `upstream`: the server's own name for the tool, when it is not one a binding can hold
    (`createIssue` is bound as `create_issue`).
- **F4-16a.** *Added in 1.5.0.* A mandate pins each checker pack it uses
  (`data.checkers[]`) as it pins a tool binding: by module, version and the SHA-256 of the
  pack's code (`interlock.checker_packs.pack_digest`, over every file of the package). A
  checker of a pack runs only if exactly that code is installed: compilation, and so a
  verifier's replay of the policy (V4), refuses otherwise, naming the pack and whether it is
  missing, another version, or not the code pinned. A change to a pack's code is a change of
  authority.
- **F4-16b.** *Added in 1.16.0.* Three members say what a tool's result is, and so what a
  session holds once the agent has seen it (F8-13). Each is written only when used, so
  every binding written before keeps its digest.
  - `trust`: `principal` or `untrusted`. The default, `system` (the deployment's own
    records), is never written. `untrusted` brings the label `untrusted`.
  - `confidentiality`: `secret` brings `secret`; `tenant` brings
    `partition:tenant=<the session's tenant>`; *(added in 1.19.0)* `private` brings
    `private`: what the deployment's own systems hold that is not for everyone.
  - *(Added in 1.19.0.)* `egress`: `{<argument>: "url" | "email" | "repository"}`, the
    top-level arguments that name where a call sends: a URL's host, a recipient's domain, a
    repository's `owner/name` (with an `owner` argument when the name has no slash). Every
    one is an argument of `input`. A passthrough binding that declares one is a send as
    well as a read (F8-14).
  - `quarantine`: `{"reader": <scope>, "output": <schema>}`, on a passthrough binding
    behind which a reader sub-agent works under its own lineage, `reader`. `output` holds
    no free text: integers, numbers and booleans; strings with an `enum`, or a `pattern`
    and a `maxLength` of at most 64; arrays of at most 16 of those; objects whose every
    property is listed and required, with no other. Such a result brings
    `quarantined:<tool>` in place of the binding's other labels: what crossed is a typed
    value. A result outside `output`, or a `reader` whose lineage is not bound, or whose
    version in force allows a table or a sink, brings `untrusted` instead, and the bridge
    logs why.

## 4.4 Ticket

```json
{
  "v": "FIDU1", "type": "ticket",
  "ticket_id": "c1d0…",
  "mandate": {"mandate_id": "2d0b…", "version": 3, "digest": "<hash>"},
  "class": "extension",
  "raised_at": "2026-10-18T10:02:11.120391Z",
  "not_after": "2026-10-18T11:02:11.120391Z",
  "observed": {"ledger": {"sequence": 18233, "head": "<hash>"},
               "log": {"seq": 412, "hash": "<hash>"}},
  "evidence": {
    "quote": {"id": "9a7e…",
              "record": {"log": "fiduciary-runtime", "seq": 88, "hash": "<hash>"},
              "needed": "0.42000000", "requested": "12.50000000",
              "spent": "237.11000000", "available": "0.08000000",
              "estimate": "milestones", "expires_at": "2026-10-18T11:02:11.120391Z"},
    "progress": {"committed": 41, "rows": 63,
                 "receipts": {"log": "fiduciary", "tree_size": 1201, "root": "<hash>"}}
  },
  "options": [
    {"resolution": {"action": "grant", "quote": "9a7e…", "amount": "12.50000000"},
     "digest": "<hash>", "quorum": 2},
    {"resolution": {"action": "decline", "quote": "9a7e…"},
     "digest": "<hash>", "quorum": 1}
  ],
  "agent": {"statement": "Need a bit more budget to finish the last three refunds."},
  "sig": {"alg": "ed25519", "key_id": "…", "signature": "…"}
}
```

- **F4-17.** `evidence` is typed per class (section 7.1). It holds ids, digests, counts,
  amounts and instants read from interlock and AgentGov, never prose. Every digest in it
  names an artifact the bundle can carry.
  `observed` names the heads the evidence was read at, and both are checked:
  - `log` is the FIDU1 log's head, the record the ticket's own `ticket.raised` follows.
    Replay refuses a ticket that observed any other.
  - `ledger` is the ledger's entry count and head hash. `verify`, given the ledger, names a
    ticket whose entry the ledger does not hold with that hash, or that does not precede
    the anchor of the ticket's record.
- **F4-18.** `agent.statement` is the only agent-authored text in a ticket, clipped to 512
  characters.
  - It enters no decision, no rule, no option, and no digest except the ticket's own.
  - A principal client shows it apart, labeled as the agent's claim (F7-3).
- **F4-19.** An option's `digest` is `SHA-256(canonical_bytes(resolution))`. A resolution
  names everything it does:
  - the action;
  - every target, with the state the ticket observed it at: a message's delivery-log head,
    a quote's record hash, a proposal's plan hash;
  - every amount.
- **F4-20.** A principal MAY approve a narrowing of an option instead: the same action, a
  subset of its targets, and an amount no larger. A narrowing is a resolution of its own,
  with its own digest. Approvals of different resolutions never add up.

## 4.5 Approval

```json
{
  "v": "FIDU1", "type": "approval",
  "approval_id": "e3f9…",
  "charter": {"charter_id": "6f1c…", "version": 1},
  "principal": "head-ops",
  "subject": {"type": "ticket", "digest": "<ticket digest>"},
  "resolution": "<resolution digest>",
  "decision": "approve",
  "issued_at": "2026-10-18T10:05:40.004211Z",
  "not_after": "2026-10-18T10:35:40.004211Z",
  "sig": {"alg": "ed25519", "key_id": "…", "signature": "…"}
}
```

- **F4-21.** `subject.type` is one of:
  - `ticket`;
  - `mandate` (an issuance or an amendment);
  - `revocation` (of a mandate digest);
  - `charter`;
  - `suspension` (of a principal's key). Its digest is that of the object
    `{"v": "FIDU1", "type": "suspension", "charter_id", "principal", "key"}`.

  `resolution` is a digest for a ticket, and `null` for every other subject: the subject is
  then itself what is approved.
- **F4-22.** `decision` is `approve` or `decline`. An approval is at most 2,048 canonical
  bytes. *Amended in 1.17.0* (it was 1,024): a passkey's signature carries its
  `authenticator_data` and `client_data_json` (§3, F3-2), and an approval signed with one
  is about 1,100 bytes. An Ed25519 approval stays under 1,024.
- **F4-23.** `not_after` is the principal's own bound on the approval. It never extends a
  ticket's deadline or a quote's expiry. A warrant expires at the earliest of the three
  (§4.6).

## 4.6 Warrant

```json
{
  "v": "FIDU1", "type": "warrant",
  "warrant_id": "77b2…",
  "ticket": {"ticket_id": "c1d0…", "digest": "<hash>"},
  "resolution": {"action": "grant", "quote": "9a7e…", "amount": "12.50000000"},
  "resolution_digest": "<hash>",
  "basis": {"approvals": ["<approval digest>", "<approval digest>"]},
  "formed_at": "2026-10-18T10:05:41.310022Z",
  "not_after": "2026-10-18T10:35:40.004211Z",
  "sig": {"alg": "ed25519", "key_id": "…", "signature": "…"}
}
```

- **F4-24.** `basis` takes one of two forms:
  - `{"approvals": [...]}`: the digests of exactly the approvals counted, sorted;
  - `{"rule": {"mandate": "<digest>", "id": "<rule id>"}}`: for an autonomous resolution
    (§7.4).

  A verifier recomputes the basis from the documents. It never trusts the warrant's claim
  that the basis holds.
- **F4-25.** `not_after` is the minimum of:
  - the ticket's `not_after`;
  - every counted approval's `not_after`;
  - any expiry the resolution's target carries: a quote's `expires_at`, or a compensation's
    deadline unless the resolution is `compensate_late`.

## 4.7 Records: the FIDU1 log

Fiduciary's own acts are records in a hash-chained, signed log. It is built as ILOK1 is
(`interlock.records`), with FIDU1's framing:

```json
{"v": "FIDU1", "type": "record", "log": "fiduciary", "seq": 412,
 "kind": "warrant.formed", "issued_at": "…Z", "body": {"…": "…"},
 "prev": "<hash of record 411>",
 "sig": {"alg": "ed25519", "key_id": "…", "signature": "…"}}
```

| Kind | Its body names |
|---|---|
| `charter.adopted` | the charter digest, and the approvals counted |
| `principal.suspended` | the principal, the key, and the approvals counted |
| `mandate.issued` | the mandate digest, its `prev`, and the approvals or warrant counted (for a derived mandate, `derived` and the parent digest) |
| `mandate.bound` | the digest, the AgentGov delegation entry, the engine's chain, and the compiled digest |
| `mandate.rebased` | the descendant, and its new parent version |
| `mandate.suspended`, `mandate.revoked`, `mandate.expired` | the digest, the approvals for a revocation, and the AgentGov trip entries |
| `ticket.raised` | the ticket digest |
| `approval.recorded` | the approval digest, the principal, and the decision |
| `approval.refused` | the submission's digest, and why it never counts |
| `warrant.formed` | the warrant digest |
| `ticket.lapsed`, `ticket.declined` | the ticket digest |
| `execution.intent` | the warrant digest, its steps in order, and each step's precondition |
| `execution.applied`, `execution.refused`, `execution.abandoned` | the intent; and per step what it reached: ILOK1 intent and outcome hashes, ledger entry ids, plan hashes and receipt ids |
| `session.opened`, `session.closed` | a bridge session: its mandate version, tenant, trajectory and billing scope; at its close, every scope it billed, in order |
| `session.refused` | a call the session refused before anything was built or metered: the refusal's code, and the tool only when a version the session runs pins it, or it is a built-in |
| `session.labeled` | *(added in 1.16.0)* a call whose result brought a provenance label the session did not hold: the session, its lineage, the tool (or the SDK's source), the labels it brought, and every label the session holds after |
| `session.read` | *(added in 1.19.0)* a passthrough tool's result, under a version with `provenance`, that tracked values or counted toward a read budget: the session, its lineage, the tool, the turn, how many records, the values tracked (keyed digests, by label), `served`, `withheld` or `shadow`, and the rules broken |
| `session.sent` | *(added in 1.19.0)* a call that carries data out, judged before it left (F8-14): the session, its lineage, the tool, the turn, whether it is a plan, every label the session held (from its records), its destinations, its bytes, the tracked values it carried (by digest), `allowed`, `refused` or `shadow`, and the rules broken |
| `turn.closed` | *(added in 1.17.0)* an agent turn of the lineage ended, holding requests: the turn, the lineage, `released` (every plan of the turn committed) or `cancelled` (one did not, or the turn ended in an exception), the requests it held, and why. The operator intent that releases or cancels them cites it (F7-17, V7). *(Amended in 1.18.0:* a cancelled turn first undoes its committed plans, latest first, each by a `plan.undone`; the record then lists, only when there are any, `undone` (each plan, the plan that undid it, and its `plan.undone` record) and `kept` (each plan that could not be put back, and why), and `messages` may be empty when one of the two is not.) |
| `plan.undone` | *(added in 1.18.0)* a committed plan of the lineage put back exactly: the plan, the plan that undid it, both plans' change digests (Interlock's `(kind, id, before, after)`, sorted; the undo's are the plan's with before and after swapped, F7-18), and why: the turn that did not finish, or the warrant that ordered it (`FIDU1 warrant <digest>`). V14 holds both lists to the digests the escrow chain's `COMMITTED` records name |

- **F4-26.** Hashing and anchoring follow ILOK1:
  - A record's hash is the SHA-256 of the canonical bytes of the whole signed record.
  - The first record's `prev` is 64 zeros.
  - Each record is anchored into AgentGov as a zero-value `ANCHOR` entry on the scope
    `fiduciary`, with the memo `FIDU1 <log> <seq> <hash>`.
  - *Amended in 1.4.0.* A record of a **sealed log** (`[service] seal_key`) carries one
    more member, `seal`: two tags, 64 hex each, sorted, that say whose the record is so
    that only that party's keys can tell (F9-7). Its anchor's memo repeats them:
    `FIDU1 <log> <seq> <hash> <tag> <tag>`. A log is sealed from its first record or
    never: the service refuses to seal a log begun without seals, or to write an unsealed
    record into a sealed one. A log that is not sealed writes no `seal`, and every record
    and memo keeps its bytes.

  A log truncated or rewritten after its records were anchored disagrees with the ledger
  (V10).

  *Amended in 1.11.0:* records are anchored in their order. A record whose anchor the
  ledger refused (a busy file, a failover) used to stand unanchored while the next was
  anchored at once, and the repair a turn later anchored it after its successor, which V12
  then named as tampering, for good. Now a record is anchored only once every record before
  it is. A process that anchored the record before anchors the next at once. Otherwise,
  each record in the gap (one the ledger refused, one a crash left, or one another
  process wrote: a cluster's executor and writer both append to the log) is looked up in
  the ledger by its memo and anchored first if it is not, oldest first; `anchor_pending`
  stops at the first the ledger refuses. A log opened in a new process checks the whole
  log first. Two processes may then both anchor a record: a record's anchor is its first
  (V10, V12, and the in-browser checks), and each record's first anchor follows its
  predecessor's.
- **F4-27.** The log holds digests. The documents it names are stored beside it,
  content-addressed, and each is checked against its digest when read. Row data, payloads
  and transcripts never enter the log or any document (E3-11's posture).

---

# 5. Monotone delegation

## 5.1 The order

`child ⊑ parent` ("the child refines the parent") is a field-wise order on mandates.
`refines(child, parent)` returns every field where the order fails. It is empty exactly
when `child ⊑ parent`.

- **F5-1.** ⊑ is reflexive and transitive: each field's order is a partial order, and ⊑ is
  their product. A chain of derivations is therefore bounded by its root, at any depth.
- **F5-2.** A derived mandate is valid iff all three hold:
  - `delegation_problems(child, parent_in_force) = ∅`: `refines` is empty, and so are the
    three lineage rows of §5.2 (marked *lineage*), which relate a child to its parent
    rather than ordering two mandates' bounds. They are kept out of ⊑ because no mandate
    is its own child, and ⊑ is reflexive;
  - `parent.delegation` is not null;
  - the parent's derivation budget (`max_depth`, `max_children`) allows it.

  Validity rests on that predicate, not on the service's signature. The signature attributes
  the derivation and orders it. A compromised service that mints a derived mandate mints
  one no wider than its parent.
- **F5-3.** What bounds an amendment depends on where the mandate sits:
  - A root mandate's amendment is bounded by the charter's authority alone. Its issuers may
    widen it, which is why it needs their quorum.
  - A child's amendment is bounded by its parent: whoever issues it, it is ⊑ the parent's
    version in force.

  Only an amendment of the parent makes room for a wider child.

## 5.2 Field rules

| Path | Compiles to (section 6) | `child ⊑ parent` iff |
|---|---|---|
| `term.not_before`, `term.not_after` | the session's validity | `not_before ≥`, `not_after ≤` |
| `subject.funded_from` | the AgentGov delegation | *lineage:* equals `parent.subject.scope` |
| `roster.principals` | who may approve | ⊆ |
| `roster.quorums.<granting class>` | approvals required | ≥ (with ⊆ above, every child quorum is a parent quorum) |
| `roster.quorums.revoke`, `.reduce` | approvals required | ≤ (a child is never harder to stop) |
| `budget.envelope` | `delegate(funded_from, scope, envelope)` | ≤ `parent.budget.envelope`; *lineage:* ≤ `parent.delegation.envelope` |
| `budget.per_call`, `budget.max_output_tokens` | the `Interceptor` ceilings `hold` and `max_output_tokens` | ≤ |
| `budget.models` | the bridge's model allowlist | ⊆ |
| `governance.max_calls`, `.seconds` | `GovernancePolicy.max_calls_per_window`, `.window_seconds` | `max_calls ≤` and `seconds ≥` (any shorter window lies inside a longer one, so the child's bound implies the parent's) |
| `governance.fleet_velocity` | `GovernancePolicy.fleet_velocity` | true if the parent's is |
| `governance.cognitive.max_identical_repeats`, `.max_similar_streak`, `.min_cycle_repeats` | `CognitivePolicy` | ≤; and `min_cycle_repeats` ≥ 2 while the parent's `max_cycle_period` and `min_cycle_repeats` are both ≥ 2, since AgentGov's cycle detector does not run below 2 |
| `governance.cognitive.similarity_threshold`, `.result_similarity_threshold` | `CognitivePolicy` | ≤ (a lower threshold counts more pairs as stagnant) |
| `governance.cognitive.max_cycle_period` | `CognitivePolicy` | ≥ (longer cycles are looked for too) |
| `governance.cognitive.min_novelty_ratio` | `CognitivePolicy` | ≥ |
| `governance.cognitive.exempt_tools` | `CognitivePolicy` | equal: a child that judged a call its parent exempts would see it between two others, and a repeat the parent counts would break (F5-11 found it) |
| `data.tables` | `TableAllowlist`, `NoDelete`, `bound_statements` | tables ⊆; per table, operations ⊆. *Amended in 1.8.0:* the map may be empty, so the mandate allows no table and every row a plan writes is refused. That is the mandate of an agent whose tools write nothing but outbound requests (an MCP server's write tools, §10.10). Before 1.8.0 an empty map was malformed. |
| `data.tenants` | `tenant_allowlist` | ⊆; `"*"` only under `"*"` |
| `data.declared_tenants` | `TenantIsolation(declared=…)` | true if the parent's is |
| `data.max_rows` | `BlastRadius` | ≤ |
| `data.max_tenants` | `TenantIsolation` | ≤ |
| `data.drawdown` | `ColumnValueGuard`, `TenantDrawdownGuard` | every parent guard `(table, column, per)` on a table the child allows is kept, with `max_drop ≤` and `max_rise ≤` (a bound the parent sets is kept). *Amended in 1.16.0:* a guard on a table the child does not allow was required too, and a mandate may not guard a table it does not allow, so no child that changes none of a parent's guarded tables (a reader, F4-16b) could be derived; as with `outbound.caps`, such a guard binds nothing and is no longer required |
| `data.partitions` | `TenantIsolation(dimension=…)` | *amended in 1.4.0:* every parent dimension is kept, `max ≤`, declared if the parent's is |
| `data.receipt_tenants` | the `ReceiptIssuer`'s `tenants` | *amended in 1.4.0:* `"declared"` if the parent's is |
| `budgets` | an Interlock `Meter` per unit | *amended in 1.4.0:* every parent unit is kept, with the same `places` and `measure`; `envelope ≤`, `per_plan ≤` |
| `data.stated_footprint` | `StatedFootprint` | `tolerance ≤`; blocking if the parent's is |
| `data.agreements`, `data.facts` | `CrossEffectAgreement`, `FactAgreement` | ⊇: every parent rule, verbatim |
| `outbound.sinks` | `SinkAllowlist`, the narrowed `SinkRegistry` | sinks ⊆; per sink, operations ⊆, `max_attempts ≤`, `not_after_seconds ≤`, `max_payload_bytes ≤` |
| `outbound.max_per_plan`, `outbound.per_sink` | `OutboundCount` | ≤ (absent means unbounded, and is allowed only where the parent's is absent) |
| `outbound.caps` | `PayloadAmountCap` | every parent cap is kept; currencies ⊆; each `maximum ≤` |
| `outbound.recipients` | `RecipientAllowlist` | every parent rule is kept: `fields ⊇`, `domains ⊆`, `addresses ⊆`, tenant domains ⊆ per tenant, `subdomains` only if the parent allows it. *Amended in 1.4.0:* a tenant's entry with an opening is exactly the entry it opens under the parent's `sealed`; a child's `sealed` is its parent's or absent |
| `outbound.tenants` | `OutboundTenantIsolation` | `max_tenants ≤`; `require_tenant` if the parent's is |
| `windows` | `RateWindow`, namespaced (§5.3) | inherited, never listed: a child names only windows it adds |
| `tools.statements` | `bound_statements` | `"bound"` if the parent's is |
| `tools.bindings` | the session's tools | ⊆, by name and digest |
| `recovery` | `RecoveryPolicy` | null, or every bound tighter (see the list below this table) |
| `extension` | `BudgetGuard`, and fiduciary's caps | null, or every bound tighter (see the list below this table) |
| `escalation.max_open`, `.ttl_seconds` | ticket bounds | ≤ |
| `escalation.auto` | autonomous resolution | each child rule tightens the parent rule with its id: the same class and resolution, and every `when` bound at least as strict |
| `delegation` | derivation | null; or `max_depth ≤`, `max_children ≤`, `envelope ≤`; *lineage:* `max_depth ≤ parent.max_depth − 1` |

A non-null child `recovery` is tighter only if the parent's `recovery` is not null and every
one of these holds:

- `reserve ≤`, `step_estimate ≤`, `max_steps ≤`;
- `directives ⊆`, by id and digest;
- `revoke_on ⊇`;
- `revocable` is null (every granted tool), or ⊇ a non-null parent set;
- `token_ceiling ≤`, and not null if the parent's is not;
- `guidance` is on only if the parent's is;
- `channel` and `funding` are equal.

A non-null child `extension` is tighter only if the parent's `extension` is not null and
every one of these holds:

- `max_grant ≤`, `max_total ≤`;
- `margin ≤`, `ttl_seconds ≤`;
- `auto` is null, or the parent's `auto` is not null and each of the child's bounds ≤ the
  parent's.

*Added in 1.16.0.* A child of a parent with `provenance` keeps it, or a stricter one:

- `untrusted.kinds` and `untrusted.sinks` ⊇ the parent's (or `*`);
- each parent `egress` label is in the child's, clearing a subset of the parent's sinks;
- `rule_of_two` is on if the parent's is;
- `on` is `refuse` if the parent's is;
- *(added in 1.19.0)* each `destinations` list the parent has, the child has, admitting no
  name the parent's does not (each one of the parent's, as written); `values` if the
  parent's; each `budget` the parent sets, no larger, and per turn where the parent's is.

A reader sub-agent's lineage (F4-16b) is an ordinary child, derived with no table and no
sink: it may read untrusted input and change nothing.

## 5.3 Aggregates

A field-wise order bounds each plan, but not a sum. Five children each allowed $2,000 a day
can refund $10,000 a day between them. Three aggregates matter, and each is bounded across
the subtree.

- **F5-4. Money.** Every lineage scope is funded by `delegate`, so AgentGov's delegation
  invariant holds: no descendant spends or re-delegates more than its ancestors granted it,
  at any depth (agentgov ARCHITECTURE B.5). Extensions are bounded twice:
  - by `extension.max_total`;
  - by the parent's balance, since `BudgetGuard.grant` delegates them beside the scope, from
    its parent.
- **F5-5. Windows.** A mandate's window `w` compiles to an interlock `RateWindow`:
  - it is named `f<h>_<w>`, where `h` is the first 16 hex characters of
    `SHA-256(mandate_id ‖ "\n" ‖ w)`;
  - `per` is `"global"` for `"lineage"`, and `"tenant"` for `"tenant"`;
  - every descendant's engine is compiled with every ancestor's windows, unchanged.

  Interlock keeps one history per window name and key. Every plan of the subtree therefore
  adds to the ancestor's single history, and the ancestor's limit bounds the subtree's
  total, measured exactly under interlock's window locks. Two more consequences:
  - The name is derived from `mandate_id`, which does not change between versions, so an
    amendment never resets a window's history. A mandate cannot escape its window by being
    re-issued.
  - If two compiled names collide, their histories merge. Each window then holds the merged
    history to its own limit, which is stricter, never looser.
- **F5-6. Children and depth.** The service counts `delegation.max_children` and
  `max_depth` from the log, at derivation. Together they bound how many lineages a subtree
  holds. The money bounds them too (F5-4).

## 5.4 Rebasing and revocation

- **F5-7.** When a parent is amended, the service evaluates `refines` for every descendant,
  depth first. This happens in the same log transaction that records the amendment.
  - A descendant still ⊑ the new parent gets `mandate.rebased`.
  - A descendant no longer ⊑ the new parent gets `mandate.suspended`. Its scopes are tripped
    (§5.5) until a new child is derived under the new version.
- **F5-8.** A mandate may be revoked by any one of these:
  - its own roster's revocation quorum;
  - the revocation quorum of any ancestor in force;
  - the charter's revocation quorum.

  Revocation cascades to every descendant.

## 5.5 What revocation does, in interlock's and AgentGov's terms

Revocation, expiry and suspension each trip scopes in one AgentGov transaction:

- the subject scope, and each of the lineage's satellite scopes, are tripped;
- the reason is `FIDU1 revoked <digest>`, or `expired`, or `suspended`.

Satellites are the subject's siblings in AgentGov's tree, not its children, so tripping the
subject alone would not halt them. The trips have four consequences:

- **The subtree halts.** The subject's whole subtree is halted, because AgentGov's breaker
  latches over a subtree.
- **No commit.** A plan in flight does not commit. Interlock re-reads the breaker
  immediately before the substrate's commit, and refuses a halted scope (E3-8, E3-9).
- **No delivery.** A message of the lineage is held at delivery, not sent, because the
  relay checks the scope's breaker before every call.
- **The engine closes** at the plan boundary.

- **F5-9.** A revocation takes effect at the ledger sequence of its trip. The bundle
  verifier holds every receipt and delivery of the lineage to that sequence (V11).

## 5.6 Semantic monotonicity

The table in §5.2 is a syntactic sufficient condition. What it must imply is semantic:

> For every `child ⊑ parent` and every `(plan, diff)`: if the child's compiled checkers
> admit the plan, the parent's compiled checkers admit it.

**Why it holds.** Within one checker, it holds by construction wherever a field compiles to
a checker whose predicate is monotone in that field. A higher row limit admits everything a
lower one does, and a larger table set admits everything a smaller one does.

Across checkers, it holds because interlock unions every checker's violations and blocks on
any of them (E2-14, E2-15). Adding a checker therefore never admits a plan that one fewer
checker would refuse. A child that keeps every parent rule and tightens its parameters
admits a subset.

- **F5-10.** Fiduciary MUST test the semantic property, not only the syntactic one.
  Interlock's checkers are pure functions of `(plan, diff)` (E2-12), so the property is
  testable without a database.
  - A property test generates parents, narrowings and diffs (rows, tenants, outbound
    requests, window measures), and asserts the implication for every compiled checker
    type.
  - A second test widens one field at a time and asserts that `refines` names it.
  - If a checker's predicate turns out to be non-monotone in a parameter, the table is
    wrong and is changed.
- **F5-11.** The same property is stated for the cognitive breaker. On generated call
  sequences, a child's `CognitivePolicy` trips on every trajectory the parent's does.
  AgentGov's detectors are deterministic given their inputs, so this too is testable
  offline.

---

# 6. Compilation

## 6.1 Purity

```python
def compile(lineage: Sequence[Mandate], *, deployment: Deployment) -> CompiledMandate: ...
```

`lineage` is the mandate's version in force, and every ancestor's version in force, root
first. `deployment` is a snapshot of:

- the sink registry vouched for by interlock's last signed install (`operator.installed` in
  the operator log);
- the observed tables;
- the AgentGov ledger's genesis hash;
- the tool binding documents the mandate pins.

- **F6-1.** `compile` is pure: no I/O, no clock, no randomness, no environment. Two calls on
  equal inputs return equal results, in any process and under any `PYTHONHASHSEED`.
- **F6-2.** `CompiledMandate.digest` is the SHA-256 of the canonical JSON of the compiled
  description: every constructor below with its arguments, with sets sorted. It is
  fiduciary's own encoding and depends on no `repr`.
- **F6-3.** Compilation fails closed. These all make `compile` fail, and it lists every
  reason:
  - a table the substrate does not observe;
  - a sink or operation the installed registry lacks;
  - a pinned tool binding with no matching document;
  - a window name longer than 63 characters once namespaced;
  - *(1.5.0)* a pinned checker pack not installed as pinned (F4-16a).

  Nothing is bound.

## 6.2 What a mandate compiles to

Interlock 1.0.2 ships 17 checker types (`interlock.invariants.BUILT_IN_CHECKERS`). A mandate
compiles to every one that applies. The engine adds a `RateWindowCheck` for each window, and
fiduciary adds three checkers of its own (§6.3).

| Compiled | Constructed as | When |
|---|---|---|
| `TruncationGuard()` | `acknowledged_unknown` from `data.acknowledge_unknown`, only when it names some (1.5.0) | always |
| `NoSchemaChange()` | — | always |
| `BlastRadius(max_rows)` | `data.max_rows` | always |
| `TenantIsolation(max_tenants, declared=…)` | `data.max_tenants`, `data.declared_tenants` | always |
| `TableAllowlist(tables)` | `sorted(data.tables)` | always |
| `NoDelete(granted_tables)` | the tables whose operations include `delete` | always |
| `StatedFootprint(tolerance=, severity=)` | `BLOCKING` if `blocking`, else `ADVISORY` | when present |
| `ColumnValueGuard(table, column, max_drop_fraction=)` | each guard with `per: "table"` | per guard |
| `TenantDrawdownGuard(table, column, max_drop_fraction=)` | each guard with `per: "tenant"` | per guard |
| `TenantIsolation(max, declared=, dimension=)` | each `data.partitions` entry (amended in 1.4.0) | per dimension |
| `ColumnValueGuard`/`TenantDrawdownGuard(…, max_rise_fraction=, dimension=)` | a guard with `max_rise`, or `per: "partition:<dimension>"` (amended in 1.4.0) | per guard |
| `Meter(ledger, measure, per_plan, scope=subject)`; the engine adds its `MeterCheck` | each `budgets` entry (amended in 1.4.0), held on the lineage's subject in that unit's ledger | per unit |
| `CrossEffectAgreement(sink, operation, field=, table=, column=, measure=, key=, also=)` | `data.agreements` | per rule; `also` only when the rule names it (interlock 1.2.0) |
| `FactAgreement(kind, field=, table=, column=, key=, exempt=)` | `data.facts` | per rule |
| `SensorAttestation(sensor, keys)` (1.5.0) | `data.sensors` | per sensor |
| a pinned pack's checker, `load_pack(PackPin(module, version, digest)).checker(checker, config)` (1.5.0) | `data.checkers` | per checker |
| `SinkAllowlist({sink: operations})` | `outbound.sinks` | when any sink is mandated |
| `OutboundCount(max_per_plan, per_sink=)` | `outbound` | when bounded |
| `PayloadAmountCap(sink, operation, field=, maximum=, per=, currency_field=)` | `outbound.caps` | per cap |
| `RecipientAllowlist(sink, operation, fields=, domains=, addresses=, tenant_domains=, subdomains=, kind=)` | `outbound.recipients` | per rule |
| `OutboundTenantIsolation(fields=, max_tenants=, require_tenant=)` | `outbound.tenants` | when present |
| `RateWindow(name, span, limit, measure, per)`; the engine adds its `RateWindowCheck` | every window of the lineage, namespaced (F5-5) | per window |
| `ProvenanceGate(untrusted_kinds=, untrusted_sinks=, egress=, rule_of_two=)` | `provenance` (1.16.0; interlock 1.8.0) | when present |
| `fiduciary_mandate` | §6.3 | always |
| `tenant_allowlist` | §6.3 | unless `data.tenants` is `"*"` |
| `bound_statements` | §6.3 | unless `tools.statements` is `"any"` |

Fractions enter interlock's float parameters (`max_drop_fraction`, `tolerance`) as
`float(Decimal(s))`. The strings have at most six places, so the values round-trip exactly.

*Amended in 1.4.0.* The compiled description gains a member only where the mandate uses
the member it comes from: `budgets`, a checker's `dimension` or `max_rise_fraction`, a
cap's `unit_field`, `receipts.tenants`. Every mandate written before keeps its compiled
digest. A recipient rule whose every tenant is sealed, and that names no domain or
address, compiles to one domain no address can have (`sealed.invalid`), so it admits
nothing.

Beyond the checkers:

| Compiled | Constructed as |
|---|---|
| `SinkRegistry` | Each mandated sink's installed `SinkSpec`, narrowed: its operations cut to the mandate's, and `max_attempts`, `not_after` and `max_payload_bytes` lowered to the mandate's. `cost_per_call`, `idempotency`, `unknown_outcome` and the schemas stay as installed: the price is the registry's, never the mandate's. |
| `GovernancePolicy` | `max_calls_per_window`, `window_seconds` and `fleet_velocity` from the mandate; `max_depth` is the subject's depth plus `delegation.max_depth`; `trip_on_overdraft=True`, `trip_on_exhaustion=True` |
| `CognitivePolicy` | the mandate's cognitive fields, and AgentGov's defaults for every other field |
| `Interceptor` bounds | `hold ≤ per_call`, `max_output_tokens ≤ budget.max_output_tokens`, and the model allowlist |
| `RecoveryPolicy` | `reserve`, `step_estimate`, `max_steps`, `revoke_on`, `revocable`, `token_ceiling`, `guidance`, `channel` and `funding`; and the directives whose `sha256` matches the deployment's directive texts |
| `BudgetGuard` parameters | `margin` and `ttl`. Fiduciary enforces `max_grant` and `max_total` itself, before calling `grant`. |
| `ReceiptIssuer` | `issuer="fiduciary:<mandate_id>"` and `policy_epoch=version`, over fiduciary's receipt log; `tenants="declared"` when `data.receipt_tenants` says so (amended in 1.4.0) |

- **F6-4.** `TruncationGuard` and `NoSchemaChange` are compiled into every mandate, and no
  field controls them. A mandate cannot omit them, so neither can any child.
- **F6-5.** `GovernancePolicy` is exact where a session has a governor of its own.
  - On PostgreSQL any number of governors can share one ledger, so each session opens a
    governor with its compiled policy.
  - On SQLite, one writer serves each ledger file, so sessions share one governor. Where a
    strictest value exists across the bound mandates (`max_depth`, and the booleans), the
    governor runs it. The bridge enforces each session's velocity itself, and the
    governor's own limit is then the backstop.

## 6.3 Fiduciary's checkers

Each of fiduciary's checkers has three properties:

- **It is pure.**
- **It holds only strings, integers and sorted tuples.** Its `repr` is therefore the same in
  every process, and so is the configuration digest interlock's receipts record for it.
- **It implements `hint`.** The agent is told which constraint refused it, as interlock's
  built-in checkers do.

| Name | Holds | Blocks when |
|---|---|---|
| `fiduciary_mandate` | `mandate_id`, `version`, the mandate digest, the compiled digest, and the admitted scopes (the subject and its satellites) | `plan.scope_id` is not an admitted scope |
| `tenant_allowlist` | the allowed tenants | a measured row or an outbound request carries a tenant outside them |
| `bound_statements` | `(kind, target, SHA-256(statement))` for every effect of every pinned binding | an effect is not one that a binding carries |

- **F6-6.** `fiduciary_mandate` is compiled into every engine fiduciary builds. Interlock
  records its configuration digest in every receipt's `decision.checkers`. That digest
  commits the receipt to the mandate digest and the compiled digest, and it works today,
  without U-1.

## 6.4 Binding to a deployment

`bind(version)` runs four steps.

1. **Read every precondition** before anything is written:
   - the version is `ISSUED` and within its term;
   - its charter is in force;
   - `deployment.ledger` matches entry 1 of the ledger;
   - `funded_from` exists and is not halted;
   - `compile` succeeds;
   - the governor's `policy` trips on overdraft and on exhaustion;
   - the governor's `max_depth` reaches the subject: the compiled
     `GovernancePolicy.max_depth` less the mandate's `delegation.max_depth`. The governor is
     one per ledger, so it cannot hold each lineage to its own depth. Derivation enforces
     the depth below the subject instead, since a child deeper than its parent allows does
     not refine it (§5.2).
2. **Delegate the envelope:**
   `governor.delegate(funded_from, scope, envelope, memo="FIDU1 bind <digest>", idempotency_key="fidu1-bind-<digest>")`.
   A retried bind writes nothing twice.
3. **Build the engine:**
   `EscrowEngine(substrate, checkers=compiled, chain=EscrowChain(<chains>/<mandate_id>.chain), anchor=…, receipts=ReceiptIssuer(…, policy_epoch=version), sinks=compiled registry, windows=compiled windows, inbox=…)`.
   There is one chain per lineage, resumed across versions. Interlock checks a repair
   against its own chain's `REPAIR_PROPOSED` record, so a repair proposed under version n can
   still be submitted under version n+1, where it is adjudicated from scratch.
4. **Record `mandate.bound`**, naming the delegation entry, the chain and the compiled
   digest.

**Rebinding.** Binding a later version of a bound lineage runs the same preconditions.
Then:
- a larger envelope delegates the difference from `funded_from` to the next free
  `{scope}/ext-N`, because AgentGov delegates to a scope once;
- a smaller one releases the difference from the subject, up to what it has available;
- the engine takes the new compiled policy at its next plan boundary (F1-3).

`mandate.bound` records what is delegated in all, and the entries written.

A process's engines follow the log, wherever the binding was written: before each session
call, and at each turn of the service, the binder reads the log's head and, when it has
moved, rebinds each engine whose lineage is bound to another version, opens one for each
lineage newly bound, and closes the engine of each lineage that no longer governs. So an
amendment bound from the command line, or by another node, reaches a running session at
its next call. *(Amended in 1.0.0: before, only the binder that wrote the binding rebound
its own engines, and a long-running bridge kept adjudicating under the version it opened
with.)*

An amendment of a lineage that is bound, or that has descendants, is issued by the binder
only. It issues the version, rebases or suspends the descendants in the same log
transaction (F5-7), and rebinds what is bound, parents first. Issued alone, it would leave
the binding on a version no longer in force.

The surface consumed:

| Call | Purpose |
|---|---|
| `interlock.wiring.open_substrate`, `open_governor`, `open_anchor`, `operator_signer`, `trusted_keyring`, `live_keyring` | Build the parts as interlock's runtime and daemon do |
| `interlock.config.InterlockConfig` (`sink_registry`, `tables`, `windows`, `inbox_keyring`, `key_roots`) | The deployment snapshot `compile` reads |
| `interlock.engine.EscrowEngine` (`execute`, `repair`, `recover`, `facts`) | The write path, one engine per lineage |
| `interlock.receipts.ReceiptIssuer`, `checker_records` | Issuing receipts, and recomputing what a receipt should record |
| `interlock.settlement.Settler(..., partition=True)` | Settling the deliveries of fiduciary's engines into fiduciary's receipt log |
| `interlock.operators.OperatorLog`, `Operator` (`release`, `cancel`, `requeue`, `compensate`, `resolve`) | Outbox actions under a warrant (§7.6) |
| `interlock.extension.BudgetGuard` (`authorize`, `grant`, `decline`); `interlock.recovery.RecoveryRuntime`, `RecoveryPolicy`, `Trip`, `breaker_reason`, `spent_out` | Quotes, recovery and halts |
| `interlock.deliveries.operations` (`held`, `heads`, `snapshot`, `compensables`) | Reading the outbox for triggers |
| `agentgov.BudgetManager` (`delegate`, `release`, `anchor`, `trip`, `reset`, `transaction`, `halted_by`, `control_events`, `audit_trail`, `entries`, `node`, `scopes`, `available`, `policy`, `publish_checkpoint`) | The money, and the clock |
| `agentgov.GovernancePolicy`, `CognitivePolicy`, `CognitiveBreaker`, `Interceptor`, `govern` | Governing the session's model calls |
| `agentgov.receipts.signing` (`Signer`, `Verifier`, `Keyring`, `Ed25519Signer`, `Ed25519PublicKey`, `RemoteSigner`, `HttpRemoteSigner`, `as_async`, `parse_key`, `verifier_of`); `agentgov.receipts.kms_aws.AwsKmsSigner` | Every signature |
| `agentgov.receipts` (`canonical_bytes`, `loads_strict`, `ReceiptLog`, `ReceiptBundle`, `verify_bundle`, `MerkleTree`, `verify_inclusion`) | Encoding, receipts and proofs |

## 6.5 Evidence that the compiled policy ran

- **F6-7.** Every receipt of a mandated scope MUST show all three:
  - `issuer = "fiduciary:<mandate_id>"`;
  - `decision.policy_epoch` equal to a version of that lineage that was in force at the
    receipt's ledger anchor;
  - a `fiduciary_mandate` checker record whose configuration digest equals what
    `checker_records` computes for that version's compiled `fiduciary_mandate`.
- **F6-8.** Once U-1 lands, every checker record the compiled set implies MUST be present,
  with that configuration digest. Extra records are allowed, since an extra checker only
  tightens (§5.6). A lineage's receipts issued before its deployment's Interlock had U-1
  precede, in the ledger, its first receipt with canonical set digests: those are held to
  the rule below, and noted; every receipt after it, to this one. *(Amended in 1.0.0.)*

  Until U-1, checkers whose configuration holds a set are checked by name only:
  `TableAllowlist`, `NoDelete`, `SinkAllowlist`, `RecipientAllowlist`, and the others that
  keep a `frozenset`. Their digests vary with the hash seed. Measured on interlock 1.0.2:
  - `table_allowlist` over four tables gave four different digests under four seeds;
  - `sink_allowlist` gave two.

---

# 7. Escalation, quorum and warrants

## 7.1 Triggers

| Class | Raised when | Read through | Typed evidence | Resolutions |
|---|---|---|---|---|
| `refused` | a session's plan is refused, and `EscrowEngine.repair` returns a proposal | `StageResult`, `Repair` | the refused receipt's id and digest; `blocked_by`; the proposal's plan hash; `kept` and `dropped`, with ids and causes; `exhaustive`; `trials` | `accept_repair`, `reject` |
| `held` | a message of the lineage is `held`: its scope was halted when a relay came to deliver it | `deliveries.operations(...).held(scope)` and `heads`; `governor.halted_by`; `interlock.recovery.breaker_reason` and `spent_out` | each message's id, head, sink, operation and payload hash; the halting scope, its reason, and whether that reason is `spent_out` | `release` (with `reset` first when the halt is spent out), `cancel` |
| `dead` | a message of the lineage is dead | the outbox's `snapshot` | the message's id, head and attempts, and the class of its last outcome | `requeue`, `cancel` |
| `undo` | the agent asks to undo a committed plan (`fiduciary_request`), or a principal opens one (`fiduciary undo`, the console's Undo, 1.18.0) | `compensables(plan_id)`, and what the plan's commit kept (1.18.0) | the plan id; each delivered original's id, head, deadline and compensation operation; whether any of them is late. *(Amended in 1.18.0:* when the plan's commit kept what undoes it, `changes` (the hash its change digests have, and how many), `pending` (its requests not sent yet), and, for an undo asked in part, `cannot` (each request sent with no compensation, and its effect); `messages` may then be empty.) | `undo` (1.18.0, when `changes` is present), `compensate`, `compensate_late`, `reject` |
| `extension` | `BudgetGuard.authorize` returns an `ExtensionRequest`, directly or through `RecoveryRuntime.hold` or `RecoveryExhaustedError` | the quote, and its ILOK1 `extension.quoted` record | the quote's id and record hash; `needed`, `requested`, the spend, the estimate method, and `expires_at`; the receipt-log checkpoint its proof of work names | `grant`, `decline` |
| `amend` | the agent asks for a bound it lacks (`fiduciary_request`), or a principal proposes a version | the proposed mandate | its digest; `refines(proposed, current)` read both ways, as the diff a principal reviews | `amend`, `reject` |
| `provenance` *(1.16.0)* | a session's plan is refused by `provenance_gate` alone, under `provenance.on: "hold"` (F4-12e) | `StageResult`; the session's `session.labeled` records | the refused receipt's id and digest; the session; the labels it held; the seqs of the records that brought them; the rules broken; the proposal's plan hash: the same plan, with a new id and the label `cleared` | `accept_repair`, `reject` |

- **F7-1.** One ticket per distinct evidence. A trigger whose typed evidence equals an open
  ticket's is folded into that ticket. It is never raised again.
- **F7-2.** `escalation.max_open` bounds a mandate's open tickets. A trigger past the bound
  raises no ticket, and its boundary stands:
  - the agent's plan stays refused;
  - its message stays held;
  - its quote stays unanswered.

  A ticket storm costs the agent its own progress, and costs principals nothing (A7).
- **F7-1a.** *Added in 1.16.0.* A `provenance` ticket asks what only a person can judge:
  whether the plan is still right, given what the agent had read. A rule may `reject` one,
  never accept it. `accept_repair` takes `roster.quorums.accept_repair`, and the warrant's
  execution runs the cleared plan, judged again from scratch: a plan labeled `cleared`
  passes the provenance gate and every other bound as before. A plan the gate refuses
  that breaks another bound too is refused, and raises nothing: no approval of what was
  read would make it pass.

## 7.2 Classes of resolution

| Resolution | Class | Auto-resolvable |
|---|---|---|
| `accept_repair` | neutral: the proposal is a sub-plan, adjudicated again from scratch | yes |
| `reject`, `cancel`, `decline` | reducing (`quorums.reduce`) | yes |
| `requeue` | granting: a message is sent again | yes, a bounded number of times per message |
| `release` of a message whose halt has cleared | granting | no |
| `reset` of a spent-out halt | granting | no |
| `reset` of any other halt (`reset_safety`) | granting | **never** |
| `compensate` | granting: a new request leaves, and a credit is booked | no |
| `compensate_late` | granting: a stale undo (E4-5) | **never** |
| `grant` | granting: new money | up to `extension.auto` |
| `amend` | granting | **never** |

## 7.3 Quorum

An approval **counts** toward resolution R of ticket T when, and only when, all six of these
hold:

1. Its signature verifies under the full public key that its named charter version pins for
   its `principal` (F3-4).
2. That principal is in the roster of the mandate version T names, and the key was not
   suspended by any record before the one that records this approval. For a revoked mandate,
   the roster is that of the nearest ancestor in force; for a root, it is the charter's.
3. `subject` is `{"type": "ticket", "digest": digest(T)}`, and `resolution` is `digest(R)`.
   R is an option of T, or a narrowing of one (F4-20).
4. `decision` is `approve`.
5. It was recorded (`approval.recorded`) before T's `not_after` and before its own
   `not_after`.
6. It is its principal's latest decision on T recorded before the warrant formed.

- **F7-3.** A principal's client MUST render a ticket from the exact canonical bytes whose
  digest it signs, never from a summary the service supplies. It renders the typed evidence
  in fixed templates, and shows `agent.statement` apart, labeled as the agent's unverified
  claim (G8).
- **F7-4.** The agent's channel has no approval surface. No MCP tool, bridge method or
  session handle submits, forwards or relays an approval. Approvals arrive only through the
  principal intake (§10.2), and they count only by signature. An agent that reaches the
  intake must still forge a principal's signature.
- **F7-5.** Distinctness is by roster principal.
  - Approvals from one principal count once, however many there are.
  - Approvals under two key ids that collide count once.
  - The roster binds each name to one full public key, and the charter forbids one key under
    two names (F4-1).
- **F7-6.** A warrant forms the moment counted approvals reach the quorum of R's class in
  the version T names. The service records `warrant.formed` in the same log transaction as
  the approval that completes it. Approvals recorded after that are still recorded, and
  change nothing.
- **F7-7.** A ticket becomes `DECLINED` when declines make the quorum unreachable for every
  option: the roster's size, less the principals who declined, falls below each option's
  quorum. It becomes `LAPSED` at its deadline. A warranted ticket also lapses when its
  warrant reaches its `not_after` with no `execution.intent`: nothing will execute it
  *(amended in 1.0.0; before, such a ticket stayed warranted)*. Either state is terminal
  (F1-6).
- **F7-8.** Reducing resolutions need `quorums.reduce` approvals. Granting ones need their
  class's quorum, and every granting quorum is at least `quorums.revoke` (F4-9). Stopping is
  never harder than starting.

## 7.4 Autonomous resolution

A mandate's `escalation.auto` rules let the service resolve a ticket without any principal.
The principals have already approved those resolutions: the rule is part of the mandate
their quorum issued.

```json
{"id": "trim-refused", "class": "refused", "resolution": "accept_repair",
 "when": {"exhaustive": true, "max_dropped": 1}}
```

- **F7-9.** A rule is a pure predicate over the ticket's typed evidence, in a closed
  vocabulary per class:

  | Class | Vocabulary |
  |---|---|
  | `refused` | `exhaustive`, `max_dropped`, `causes ⊆` |
  | `dead` | `max_requeues`, `outcome ∈` |
  | `extension` | `max_amount`, with `extension.auto.max_total` over the version's life |

  No rule reads `agent.statement`, or anything outside the ticket.
- **F7-10.** A warrant formed by a rule has `basis.rule`, and the verifier recomputes the
  predicate over the ticket (V8). Section 7.2 marks some resolutions **never**; they have no
  rule vocabulary, so no rule can name them.
- **F7-11.** An autonomous `grant` is bounded twice:
  - per quote, by `extension.auto.max_grant`;
  - over the version, by `extension.auto.max_total`. This total is counted from the log, so
    a restart does not reset it.

## 7.5 Execution

No transaction spans the outbox, the operator log and the ledger. Execution is therefore
not atomic across systems. What holds instead is exactly-once execution with exact
resolution. It runs in two phases, as interlock's operators act:

1. **`execution.intent`.** The record holds the warrant's digest, its steps in order, and
   each step's precondition as the ticket observed it: a head, a quote's record hash, a plan
   hash, a scope's halt. It is written before anything is touched, and before the warrant's
   `not_after` by the service's clock.
2. **Act**, step by step. Each step carries the warrant's digest wherever the system it
   touches signs or hashes it (§7.6). A step whose precondition no longer holds is not
   taken.
3. **The outcome**, one of two records:
   - `execution.applied`: each step reached what it named;
   - `execution.refused`: a precondition failed, or a system refused, and nothing after that
     step ran.

- **F7-12.** A warrant has at most one `execution.intent`; the log refuses a second.
  Underneath it, a second act is refused by interlock's heads, by AgentGov's idempotency
  keys and by the guard's single answer.
- **F7-13.** `resolve()` runs at start, and before every execution. For every intent with no
  outcome, it reads what the warrant's digest reached, then appends `applied` or
  `abandoned`. It looks in four places:
  - ILOK1 intents whose `reason` names the digest, and their outcomes;
  - ledger entries whose memo names it;
  - extension records whose `approved_by` names it;
  - the escrow chain's record of the proposal's plan hash.

  Nothing is guessed. A step with no evidence did not happen. A step whose ILOK1 intent is
  unresolved is first resolved by interlock's `Operator.resolve`. Evidence that is not
  settled yet leaves the intent open for a later run: an ILOK1 intent with no outcome, an
  escrow commit intent the engine's recovery has not answered, or an operator log another
  process holds.

  An execution holds a claim on its warrant (`execution:<digest>`) from its intent to its
  outcome: a file lock on SQLite, and a session advisory lock on PostgreSQL. A killed
  process loses it. `resolve()` skips an intent whose claim a live process holds, since
  that process is still acting on it.
- **F7-14.** A quote is an `extension.quoted` record of the runtime log. Where Interlock
  adopts quotes (U-3), a `BudgetGuard` opened over that log holds every quote in it that no
  record answers and that has not expired: a restart, or the writer role moving to another
  node, loses none, and a quote is answered once, whichever guard answers it. Where it does
  not, a guard holds only the quotes it issued, in memory; a step that needs a quote this
  process no longer holds is `refused`, with that reason, its ticket lapses, and the agent
  asks again. A repair proposal is held in memory either way, since it carries row data
  (F4-27): an `accept_repair` step whose proposal a restart lost is refused, and its ticket
  lapses, in the same way.
- **F7-15.** Where Interlock takes the heads (U-4), the executor gives the operator the
  heads the ticket observed, and an outbox step at a head that has moved since is refused
  before anything is signed: `execution.refused`, no ILOK1 intent names the warrant, and
  the message is free for a new ticket. Where it does not, after each outbox step fiduciary
  compares the heads the ILOK1 intent signed with the heads the ticket observed. A mismatch
  means the action reached a state no principal saw. It is recorded in
  `execution.applied`, and V8 names it, as it names one in any log written so.

## 7.6 Each resolution against interlock and AgentGov

| Resolution | Executed as | Where the warrant's digest is bound |
|---|---|---|
| `accept_repair` | `engine.execute(repair.proposal)`, unchanged | The record names the proposal's plan hash, and its receipt names the refused receipt as `repair_of`. |
| `release` | `Operator.release(ids, reason="FIDU1 warrant <digest>")` | The ILOK1 `operator.intent` body, which the executor signs and AgentGov anchors |
| `reset` | in one `governor.transaction()`: where AgentGov takes a memo (U-5), `reset(scope, memo="FIDU1 warrant <digest> reset <scope>")`; otherwise `anchor("fiduciary", <that memo>)`, then `reset(scope)` | The `CIRCUIT_RESET` entry's own memo; or the anchor entry immediately preceding it, since nothing interleaves inside a transaction. One entry names the warrant either way, and a verifier reads both. |
| `cancel` | `Operator.cancel(id, reason="FIDU1 warrant <digest>")` | ILOK1, as for `release` |
| `requeue` | `Operator.requeue(id, reason="FIDU1 warrant <digest>")` | ILOK1 |
| `compensate`, `compensate_late` | `Operator.compensate(ids, plan_id=, late=, reason="FIDU1 warrant <digest>", registry=compiled sinks)` | ILOK1. The settler credits the compensation under that authority. |
| `undo` *(1.18.0)* | first `MandateEngine.undo(plan_id)`, only when what the commit kept still has the change digests whose hash the resolution names; then each `compensate` step, then each `cancel` | The `plan.undone` record (`why` = `FIDU1 warrant <digest>`), and the undo's `COMMITTED` record in the escrow chain; then ILOK1, as for `compensate` and `cancel` |
| `grant` | `BudgetGuard.grant(quote, approved_by="FIDU1 warrant <digest>", amount=)` | The AgentGov `fund` or `delegate` memo (`extension … approved by FIDU1 warrant <digest>`), and the ILOK1 `extension.granted` record |
| `decline` | `BudgetGuard.decline(quote, declined_by="FIDU1 warrant <digest>", reason=)` | ILOK1 `extension.declined` |
| `amend` | `mandate.issued` for the approved version, rebound at the next plan boundary | The FIDU1 log |
| `reject` | recorded only | The FIDU1 log |

- **F7-18.** *Added in 1.18.0.* An undo is Interlock's (`EscrowEngine.undo`, ESCROW_SPEC
  §4.11): the plan's inverse, built from what its commit kept in the system it changed, staged
  and judged by the version bound now, committed only as exactly that inverse, and then not
  held to the size bounds. Fiduciary undoes a plan in two ways only: a turn that did not
  finish undoes its own committed plans, latest first (`turns.close`); and an `undo` warrant
  undoes the plan its ticket names, the hash of the kept change digests binding the warrant
  to exactly what is put back. A request a relay delivered with no compensation cannot be
  undone: the ticket is refused while one exists, unless the undo is asked in part
  (`fiduciary undo --partial`), and its evidence then names each.
- **F7-16.** `Operator` is opened for one execution, and closed after it. The operator log
  has one writer at a time, and interlock's vacuum and human operators open it too. A claim
  held elsewhere delays the step and fails nothing.
- **F7-17.** Interlock operators and AgentGov governors outside fiduciary keep their powers.
  Some acts on the lineage's footprint name no warrant:
  - an operator intent without `FIDU1 warrant`, or (1.17.0) without `FIDU1 turn record
    <seq>` naming a `turn.closed` record of the lineage whose outcome is the intent's action
    (`released` for a release, `cancelled` for a cancel) and whose `messages` include every
    message the intent acts on;
  - a `CIRCUIT_RESET` with no anchor before it;
  - a delegation into a lineage scope with no mandate memo.

  Such an act is ambient authority. The bundle names it (V7), and lists it as break-glass
  when the actor's key is in the charter's `break_glass` (F4-6).

---

# 8. The bridge

## 8.1 Sessions

```python
from fiduciary import Fiduciary

fid = Fiduciary.from_config("fiduciary.toml")
with fid.session("support-agent", tenant="acme") as session:
    client = session.govern(anthropic.Anthropic())   # metered, breaker-guarded, model-allowlisted
    tools = session.tool_definitions()               # the Messages API tool list, from the pinned bindings
    ...
    result = session.call("refund_order", {"order_id": 42, "amount": "19.99",
                                           "payment_intent": "pi_3Q1x9f2bK8"})
    # result.committed, result.feedback (sanitized), result.ticket (when it escalated)
```

Out of process:

```
fiduciary mcp serve --mandate support-agent --tenant acme              # stdio
fiduciary mcp serve --mandate support-agent --tenant acme --http :8765  # Streamable HTTP
fiduciary mcp proxy --mandate support-agent -- <upstream MCP server command>
```

A session is one mandate version in force, one tenant (or none), one trajectory and one
billing scope. It is recorded (`session.opened`) before its first call.

- **F8-1.** A session never exposes the engine, the substrate, the governor, the outbox or
  any signer. Its methods are `call`, `govern`, `tool_definitions`, `tickets` and `close`.
  *(Amended in 1.16.0:* and one read-only property, `labels`, every provenance label the
  session holds.) *(Amended in 1.17.0:* and `turn`, the agent turn its next plans are part
  of, which the process serving the session sets from the turn it knows of: a plan built
  in it names the turn, and its requests wait for the turn's end. An agent's tools never
  reach it.)
- **F8-2.** `session.call(name, arguments)` works in four steps:
  1. The binding must be one the version pins.
  2. The arguments must validate against its schema.
  3. The plan is built with `PlanBuilder` from the binding:
     - `scope_id` is the billing scope;
     - `trajectory_id` is the session's;
     - `intent` is `FIDU1 tool <name> <digest[:16]>`;
     - each effect's `tenant_id` comes from the session;
     - when the engine verifies inbound facts (an inbox is configured), the plan consumes
       every attested fact pending for the billing scope whose kind a `data.facts` rule
       names for a table the binding writes, and whose tenant is the session's or none.
       A refused plan consumes nothing, so the facts stay pending. *(Amended in 1.3.0:
       before it, a plan consumed no fact, and a `data.facts` rule refused every write
       it covers that no exempt value allowed.)*
  4. The lineage's engine runs the plan.

  The result carries interlock's sanitized feedback (`AgentFeedback`, `RepairFeedback`). It
  never carries the operator's evidence: the diff, the verdict, other tenants, or window
  contents.
- **F8-3.** A refused plan, a quote and the end of a recovery escalate as §7.1 says, and the
  result says so: it names the ticket's id, its class and its deadline. It never says the
  bound's value, or who the approvers are.
  - A warrant that a rule forms as the ticket is raised is executed in the session's own
    process, which holds the proposal or the quote it names (F7-14).
  - A session waiting on its `extension` ticket asks once: a halt while the ticket is open, or
    its warrant unexecuted, names that ticket again and quotes nothing more.
- **F8-12.** A session refuses a call before anything is built or metered, and records the
  refusal (`session.refused`), when:
  - no binding the lineage's version in force pins has its name, and it is no built-in
    (`unpinned`);
  - its arguments fall outside the binding's schema or the canonical domain, or exceed 16 KiB
    as canonical JSON (`arguments`);
  - the binding stamps the session's tenant, and the session has none (`tenant`);
  - a recovery step revoked it (`revoked`);
  - it is past `governance.max_calls` in `governance.seconds`, counting model calls and tool
    calls alike (`velocity`);
  - a model call names a model the mandate does not list, or one with no configured price
    (`model`);
  - a trigger finds the lineage at `escalation.max_open` (`max_open`);
  - *(added in 1.20.0)* one of its arguments, read whole as a path (one line, `.` and `..`
    resolved, case ignored), is at or under a path the deployment keeps from every call
    (`protected`; `fiduciary ci` keeps `.github/workflows` and `.github/actions`).

  The record holds no agent text: a tool name is recorded only when a version the session
  runs pins it. A plan the engine refuses is recorded by interlock instead, in its ARC1
  receipt and its escrow chain.
- **F8-13.** *Added in 1.16.0.* A session's labels only join. When a call's result brings a
  label the session does not hold (F4-16b), the session records `session.labeled` before
  it returns the result, naming the tool, the labels it brought and every label held after.
  Every plan the session builds after that carries its labels (`EffectPlan.provenance`), so
  they are in the plan's hash, and so in the verdict's and the receipt's. In the
  deployment's own process (`fiduciary.sdk`), `@gov.tool(trust=, confidentiality=)` labels a
  tool's result, and `gov.read(source, value, trust=, confidentiality=)` labels something
  the application fetched itself; the SDK opens a session for its records the first time
  it labels one, and its plans carry the labels as a session's do. A version whose
  `tools.statements` is `"bound"` admits labels only from a tool it pins. *(Amended in
  1.19.0:* under a version with `provenance`, a passthrough result that holds a credential,
  found by its format, brings `secret` as well.)
- **F8-14.** *Added in 1.19.0.* What leaves a session (`fiduciary.egress`). Under a version
  with `provenance`:
  - **A read.** A passthrough result's records are counted (the longest list in its
    structured content, else one). With `values`, the distinctive tokens of a result labeled
    `private` (eight to 256 characters, with a digit, an `@`, an inner capital, or twenty
    characters or more) and every credential found in any result are tracked, as HMAC-SHA256
    digests under a key the session makes and never records. Past `budget.records_read`, the
    result is withheld from the agent. A read that tracked a value or that a budget counts is
    recorded (`session.read`).
  - **A send** is a passthrough call whose binding declares `egress` and whose arguments name
    a destination, or a plan, when the version has `values`, `budget.bytes_sent` or
    `destinations`. Before it leaves, it is judged: the rule of two (a passthrough send
    only); `destinations` after sensitive data; with `values`, every token its arguments
    carry, as plain text, URL-decoded, and decoded once from base64 or hex, against the
    tracked digests: a secret by no send but a plan to sinks `egress.secret` clears, a private
    value only to listed destinations or, by a plan, to sinks `egress.private` clears (or any,
    with no such rule); and `budget.bytes_sent`. A send that breaks a rule is refused, and its
    feedback names the rule, never the value; under a shadow version it goes, and the record
    says `shadow`. Every send is recorded (`session.sent`).
  - What this catches is an exact value leaving, whole or under up to four layers of encoding
    (`egress.MAX_LAYERS`), and a credential split across the arguments of one call. A
    paraphrase, a value split across calls, a value shorter than eight characters, and a send
    through a channel the bridge does not serve are not seen. *Amended in 1.22.1:* this said
    "whole or encoded once", which the layered decoding and split rejoining of 1.21.0 outgrew.
  - *Amended before release:* **sibling sessions** (`fiduciary.flow`). The proxies
    `fiduciary protect` starts for one client (the process that is their parent) share a file
    under the protect root: each publishes the labels it holds (`untrusted`, `secret`,
    `private`, partition labels) and the digests it tracked, under one key kept beside the
    file. Before each call, a session whose version admits statements no binding pins
    (`tools.statements: "any"`, as every protected server's does) takes up what its siblings
    published: a `session.labeled` record and a `session.read` record of its own (no records,
    the digests), both from `fiduciary_sibling`. So a value read through one server is judged
    when it leaves through another, and each server's bundle verifies on its own. The file
    holds labels and digests, never a value; a client's file is removed once the client is
    gone. Two clients share nothing.
  - *Amended before release:* `fiduciary shadow report` adds, for each lineage, the sends
    judged, refused, and those a shadow version would have refused, by rule and tool, and the
    reads the read budget withheld or would have, read from the deployment's log.
  - *Amended in 1.20.0:* a session also takes up what was seeded for every session under the
    protect root (F8-7e), recorded from `fiduciary_workspace` or `fiduciary_ci`; the authority
    admits these two sources, and `fiduciary_sibling`, under a version that admits statements
    no binding pins.
- **F8-15.** *Added in 1.20.0.* **Agents in CI** (`fiduciary.ci`, `action.yml`). `fiduciary ci
  start` reads the job's event (`GITHUB_EVENT_NAME`, `GITHUB_EVENT_PATH`) and finds the text
  the repository does not trust: issue, pull request, review and discussion text and comments
  by an author whose `author_association` is not in `--trust` (owners, members and
  collaborators by default), anything from a fork, and any event it does not know; push,
  `workflow_dispatch`, `schedule` and `merge_group` carry none. It reads the values the MCP
  file's entries name and the `--secret` variables from its environment, and starts the CI
  proxy (`fiduciary ci serve`) as a process of its own with those variables removed from its
  environment and the values on its standard input. The proxy protects each server
  (enforcing; secrets in its memory alone, `custody.MemoryStore`; on Linux it marks itself
  not dumpable), keeps `--protected-path` (`.github/workflows` and `.github/actions` by
  default) from every call (F8-12), seeds `untrusted` when the event had untrusted text and
  every value as `secret` (F8-7e, `fiduciary_ci`), and serves each server at
  `http://127.0.0.1:<port>/mcp/<server>` to a bearer token it writes, with the URLs, into the
  agent's MCP file; a request with a browser `Origin`, without the token, or by any method but
  POST is refused. `fiduciary ci finish` stops the proxy, reads each deployment's records
  (writes made; calls refused, with why; tickets open, which nobody approves in CI), writes a
  Markdown summary to `$GITHUB_STEP_SUMMARY`, to `summary.md` and, when a call was refused or
  held, to a comment file; exports each server's bundle with its pinned keys and charter
  digest; verifies it; and exits 1 when one does not verify, or as `--fail-on` says.
- **F8-16.** *Added in 1.20.0.* **The frameworks' approval hooks** (`fiduciary.hooks`). A
  `Gate` is a session on a deployment whose mandate pins an agent framework's own tools
  (`Gate.for_tools` writes one from their definitions, as `protect` does from a server's).
  `Gate.decide` runs every check a call passes before it would run (F8-12, the outbound rules
  of F8-14) without running it: `allow`; `deny`, recorded as any refusal is; or `ask`, for a
  write the mandate holds. `Gate.seen` reads what the tool returned as a passthrough result is
  read (labels, tracked values, the read budget, which can withhold it). A call id is decided
  once. The adapters: for the OpenAI Agents SDK, `needs_approval` (true for `ask`) and an
  input and an output tool guardrail (a refusal is the content the model is shown; an `ask`
  without the framework's approval is refused); for the Claude Agent SDK, `can_use_tool`
  (`ask` goes to a callable the application gives, else is denied), and `PreToolUse` and
  `PostToolUse` hooks (a hook answers `deny` or `ask`, never `allow`, so Claude Code's own
  permissions still apply). The tools run in the framework's process: nothing they change is
  staged or measured, and an `ask` is approved by whoever answers the framework's prompt, with
  no signature.

## 8.2 MCP

- **F8-4.** `tools/list` returns the version's pinned bindings, each with its `description`
  and `input` schema exactly as the binding document holds them. It also returns two
  built-in tools, and nothing else:
  - `fiduciary_ticket_status`: read-only. It reports a ticket's state, by id, for this
    session's tickets.
  - `fiduciary_request`: raises an `amend` or `undo` ticket, with a statement of at most 512
    characters.
- **F8-5.** `tools/call` is `session.call`. A refusal is a result with `isError: true` and
  the sanitized feedback as its text. A malformed request is a JSON-RPC error, and no plan is
  built.
- **F8-6.** Over Streamable HTTP:
  - each session is bound to one bearer token, issued when the session opens and valid for
    that session alone;
  - the listener speaks TLS, or listens on loopback only;
  - a token authorizes the mandate's tools for its session, and nothing else (A8).

  The bridge serves one endpoint, `POST /mcp`, and answers with `application/json`. It
  refuses a request with no token or another token (401), one naming another session's
  `Mcp-Session-Id` (404), any other path (404) or method (405), a body past 1 MiB (413),
  and a browser request whose `Origin` is not loopback (403), so a loopback listener is
  not reachable by DNS rebinding. `fiduciary mcp serve --http` writes the token to
  `--token-file` (mode 0600), or to standard error.
- **F8-7.** `proxy` fronts an upstream MCP server. An upstream tool is exposed only where
  the mandate pins a `passthrough` binding naming it, and every call to it is metered and
  counted (F4-15). An upstream tool the mandate does not pin is not listed, and a call to it
  is refused.
- **F8-7a.** *Added in 1.17.0.* A protected proxy (`fiduciary mcp proxy --protected`, what
  `fiduciary protect` writes into a client's file) lists the server's tools when it starts,
  before every call, and when the server says its list changed. A tool whose binding has a
  `pin` (F4-16c) and whose definition now hashes otherwise, or that the server no longer
  lists, is withheld from every session: it leaves `tools/list`, a call to it is refused
  before anything is built (refusal code `withheld`), the client is sent
  `notifications/tools/list_changed`, and the change is recorded field by field in the
  deployment's `drift.json`. This holds in shadow mode too. A write the mandate lets through
  is delivered at once, in the proxy, through Interlock's relay (`Relay.deliver`), and the
  server's own answer is returned; a held write returns the hold.
- **F8-7c.** *Added in 1.17.0.* The servers `fiduciary protect` wraps under one root share
  one owner: one key file (`owner/owner.key`) that every server's charter names, until one
  passkey replaces it on every server at once, with one touch (F4-1a); the key file then
  moves to `owner/retired/`. A server protected after that starts with a key of its own, and
  its charter's next version names the passkey at once, with one touch for every server
  protected in that run; its own key is retired. Accepting what a server lists now
  (`fiduciary protect --review --accept`) keeps its deployment: each changed tool's binding
  is signed again with the deployment's developer key, a binding no longer pinned stays
  listed (under `tools/retired/`, so the plans that cite it still verify), the outbox's
  sink and `interlock.toml` follow the tools that write, and the mandate's next version pins
  the new bindings, signed and approved by the owner (two touches for every server accepted
  at once, when the owner's key is a passkey). The charter, its keys, the log and every
  record are kept. A command that changes a protected deployment (accepting, a passkey,
  `fiduciary solo`) writes `step-aside.json` there; the running proxy closes the deployment
  on its next turn, answers each call meanwhile with a refusal that asks to call again, and
  opens it again, with what changed, once the file is gone. An ask whose process is gone, or
  older than 15 minutes, is dropped.
- **F8-7b.** *Added in 1.17.0.* The bridge speaks MCP 2026-07-28 to a request that carries
  its revision in `_meta` (no `initialize`; `server/discover`; `resultType` and the server's
  name on every result; an unknown revision is answered `-32022` with the revisions spoken)
  and 2025-11-25 down to 2024-11-05 after `initialize`. Its upstream client probes with
  `server/discover` and falls back to `initialize`.
- **F8-7d.** *Added in 1.20.0.* **Remote servers and custody.** `fiduciary protect` wraps a
  remote entry (a `url` with `headers`, or Codex's `bearer_token_env_var`, `http_headers` and
  `env_http_headers`) as it wraps a local one: the entry becomes the proxy's command over
  stdio, and the proxy speaks Streamable HTTP to the URL (`fiduciary.remote.HttpUpstream`).
  To a 2026-07-28 server every request is a POST carrying `MCP-Protocol-Version`,
  `Mcp-Method` and, on `tools/call`, `Mcp-Name`, with each argument a tool marks
  `x-mcp-header` mirrored into `Mcp-Param-<name>` (base64 between `=?base64?` and `?=` when
  it is not plain ASCII); a tool whose marks break the transport's rules is left out of the
  list. A server that does not answer `server/discover` is spoken to as 2025-11-25:
  `initialize`, and every request with its `Mcp-Session-Id`; a session the server forgot
  (404) is opened again once. Answers are one JSON object or a stream of server-sent events.
  The URL is `https`, or `http` on loopback; redirects are not followed; a 401 is reported,
  and a token a client gets by OAuth stays with the client. A remote server's secret headers
  (named like a credential, a bearer or basic value, or a value in a credential's format) and
  a URL whose query carries a credential always leave the client's file; a header the client
  fills in from a variable is passed to the proxy through the entry's environment (Codex:
  `env_vars`). With `--move-secrets`, local servers' `env` values and remote servers' secrets
  go to the system's own store (`fiduciary.custody`: the macOS Keychain; the Linux Secret
  Service through `secret-tool`, the value on its standard input; the Windows Credential
  Manager through `advapi32`), or, where none answers, to a file under the protect root only
  its user can read (mode 600); without it, a remote server's secrets go to that file.
  `protect.json` says which store. The client files are Claude Desktop's, Cursor's, Claude
  Code's `.mcp.json`, VS Code's `mcp.json` (`servers`; a rewritten entry keeps
  `"type": "stdio"`) and Codex CLI's `config.toml` (`[mcp_servers.<name>]` tables replaced,
  every other line kept). A tool's `required` list is held sorted, as a set, whatever order
  the server lists it in.
- **F8-7e.** *Added in 1.20.0.* **The workspace scan and seeds.** `fiduciary protect
  --scan-secrets` reads the files under `--workspace` (not version control, dependency or
  build directories, files over 1 MiB, binary files or links) and finds each credential with
  the rules F8-13 applies to a result. With `--apply`, each value's digest, under the key of
  the root's flows (F8-14), is seeded for every protected session (`flows/seeded.json`, source
  `fiduciary_workspace`); `fiduciary ci` seeds its own (source `fiduciary_ci`). Before each
  call, a session whose version admits statements no binding pins takes up each seed as it
  takes up its siblings': a `session.labeled` record and a `session.read` record of its own,
  naming the seed's source. A seed holds labels, digests and words saying where they came
  from, never a value. Nothing the scan finds is moved: a value in a workspace file belongs to
  whatever reads that file.
- **F8-7f.** *Added in 1.20.0.* **Approvals in the client's own flow.** To a `tools/call` in
  the 2026-07-28 revision whose client declares URL-mode elicitation
  (`clientCapabilities.elicitation.url`), a write the mandate holds is answered
  `resultType: "input_required"`: one `elicitation/create` in URL mode, the console's page for
  the call's ticket (`#/desk?d=<deployment>&t=<ticket>`), and a `requestState`, an HMAC under a
  key the deployment keeps over the plan, a digest of the call and an expiry (15 minutes). A
  retry with `requestState` for the same call returns the server's own answer once the plan's
  requests are made (the proxy makes a released request itself, to read its answer); waits up
  to 20 seconds while one is held, then answers `input_required` again; and answers in words
  when the owner declined or the approval ran out, or when the client declined to open the
  page. A state this deployment did not give for this call is refused. The plan is committed
  once, on the first call; a retry never makes another. Every other client is answered in
  words, as before.

## 8.3 Model calls, halts and recovery

`session.govern(client)` wraps the SDK client with AgentGov's `govern` and `Interceptor` on
the billing scope. It applies the compiled `CognitiveBreaker`, the `hold` and
`max_output_tokens` ceilings, and the model allowlist. A halt is handled by the runtime
interlock already provides:

```
 AgentGov halt / interlock refusal ──▶ Trip.of(error) / Trip.refused(result)
        │
        ▼
 RecoveryRuntime(governor, scope, compiled RecoveryPolicy, runtime records, guard=BudgetGuard)
        │ recover(): one rung per step, append-only, recorded before the call
        ▼
 reserve spent ──▶ RecoveryExhaustedError carrying a quote ──▶ extension ticket (§7.1)
        │                                                          │ warrant: grant
        ▼                                                          ▼
 the halt stands                                 RecoveryRuntime.extend(grant): bill the new scope
```

- **F8-8.** The session's billing scope moves only to a scope the lineage owns: its recovery
  scope, or an extension's `{scope}/ext-N`, through `RecoveryRuntime.extend`. Each move is
  recorded, and `fiduciary_mandate` admits exactly those scopes.
- **F8-9.** A safety halt (one whose reason is not `spent_out`) is never answered with
  money. Interlock's `BudgetGuard` refuses to quote it, and fiduciary raises no extension
  ticket for it. Its only exits are recovery's rungs and a `reset_safety` warrant.
  - A recovery that has answered a safety halt ends with its reserve. When the reserve runs
    out, interlock's recovery may still sign a quote for more; fiduciary never escalates it.
  - With no recovery policy, a spent-out halt is quoted on the billing scope directly, and a
    grant moves billing to the `{scope}/ext-N` it funded.
  - The lineage's recovery runtime is opened at its first halt and shared by every session
    that halts while it is open. The last of those sessions to close closes it: an unsettled
    step's hold is voided, and the unused reserve returns to the scope that funded it.
  - Interlock's runtime follows one transcript, so while one session is in recovery another
    session's step is refused; that session's halt stands, though its calls bill the shared
    reserve.
  - A halt after the lineage's recovery has closed opens it again, where Interlock reopens
    a closed recovery (U-6): a fresh reserve, funded as the first was, on
    `{scope}/recovery/ext-N`, which sessions bill from then on and `fiduciary_mandate`
    admits; the ladder begins again; and only this recovery's steps decide whether it
    answers a safety halt. Where it does not, a later halt is answered as if the lineage
    had no recovery policy.

## 8.4 Trust boundary

- **F8-10.** In process, the bridge shares an address space with credentials.
  - An agent whose model only chooses tool calls and arguments is bounded by the bridge.
  - An agent that executes code it writes is not bounded by it. Such an agent MUST be
    bridged out of process: over MCP, via stdio to a separate process, or via HTTP.

  `Fiduciary.session` refuses to start in process unless the configuration says
  `in_process = "tool-calls-only"`, so the choice is written down.
- **F8-11.** Out of process, the agent's process holds an MCP connection and its session
  token, and nothing else of fiduciary's.

---

# 9. The audit bundle

## 9.1 Contents

`fiduciary export-bundle --mandate <id> [--from <seq>] [--to <seq>]` writes a bundle for a
lineage and its descendants. `docs/BUNDLE_FORMAT.md` specifies its bytes.

| Member | Holds |
|---|---|
| `manifest.json` | every member's path, type and SHA-256; the lineage; the range; the ledger cut; the exporter |
| `charter/` | every charter version, and its approvals |
| `mandates/`, `tools/` | every version of the lineage, of its ancestors and of its descendants; their approvals; the tool bindings they pin |
| `tickets/`, `approvals/`, `warrants/` | every ticket of the lineage; every approval recorded on one, counted or not; every warrant |
| `log.jsonl`, `intake/` | the FIDU1 log from record 1 to the range's last: each decision in range is taken again from the state every earlier record built. The intake items its approvals answer. |
| `ledger/` | every AgentGov entry on the lineage's footprint, meaning its scopes, its satellites and the `fiduciary` anchors. Each entry comes with an RFC 9162 inclusion proof against a ledger checkpoint of entries 1 to the anchor of the range's last record, signed by the ledger's checkpoint key (log id `agentgov-ledger:<entry 1>`), and that checkpoint's cosignatures. |
| `receipts/` | every ARC1 action receipt of the lineage and every delivery receipt of one (F9-8), as a `ReceiptBundle` with its inclusion proof and checkpoint; the receipt log's key transitions; witness cosignatures |
| `ilok1/` | the operator log's records that name a warrant of the lineage; the install records that vouch for the registry; key registrations and revocations; the lineage's runtime records (recovery and extension) |
| `escrow/` | the lineage's escrow chain records, which are digests only. They place each stage in ledger order. |
| `deployment.json` | what compiling the lineage reads from the deployment: tables, sinks, directives, and its funding scopes' depths |
| `keys.json` | every public key the bundle is verified under; the relay keys only when it holds a delivery receipt (F9-8) |

- **F9-1.** The bundle carries no row data, payloads, transcripts or secrets. It carries
  only what its source logs carry, which is digests (F4-27, E3-11). *Amended in 1.10.0:* a
  delivery receipt names the id the remote system gave what it made (a Stripe refund's
  `re_` id, a message's id). That id is a reference, not a payload: it is what the
  system's own log is matched on (F9-9).
- **F9-2.** A bundle is self-contained for the claims it makes. It does not make claims that
  need the live database, such as the outbox's full delivery logs, or interlock's
  `verify_operators` over every row. Its report names those claims. The exporter MAY attach
  interlock's verifier reports, and the bundle verifier labels them as the exporter's
  attestation, not as proof.

## 9.2 Format

The bundle is an uncompressed POSIX tar, with members in sorted order, mode 0644, owner 0
and mtime 0. One lineage over one range therefore exports to identical bytes.
`manifest.json` is canonical JSON, and the exporter signs it as a FIDU1 `bundle` document
with the service key; the signature must verify (V9). The verifier checks every member
against its digest, then on the member's own terms. *Amended in 1.11.0:* the signature was
optional, and the verifier did not rely on it. An outside audit showed what that left open:
a member's absence is checked on no one's terms. A bundle's tail cut off, or its receipts
dropped, with the manifest relisted unsigned, passed with every key pinned. The signature
makes the list of members the exporter's statement, and F9-10 holds the exporter to it.

- **F9-5.** *Amended in 1.4.0.* A **sealed** bundle (`fiduciary export-bundle --sealed`,
  format `fidb/2`) is one lineage's, to hand to the party it serves: one customer of a
  vendor's product. `log.jsonl` holds whole only the records the lineage's decisions are
  taken from: the charter's and its approvals; every record of the lineage and its
  descendants; of its ancestors, their versions, events and approvals, and the `amend`
  tickets that made a version, with what decided and executed them. Every other record is
  another lineage's, and `withheld.json` holds its place and hash alone. The documents and
  intake items in the bundle are only those the records it holds name.
- **F9-6.** A withheld record is held to two things: its place in the chain (the record
  after it links to its hash, V9) and the ledger's anchor of it (V10), which the signed
  ledger checkpoint vouches for. It is folded past, not replayed: the state moves its head
  to the record and learns nothing else. Every check that counts across lineages
  (a parent's children, F5-6) then counts fewer, so a sealed bundle can only pass where its
  whole log would; and V7 still holds every ledger entry, receipt and escrow commit on the
  lineage's footprint to a record the bundle carries. The report says how many records are
  withheld. *Amended in 1.4.0, before release:* a withheld record is also held to its seal
  (F9-7), so that no record of the lineage's own can be withheld.
- **F9-7.** *Added in 1.4.0.* **Seals.** A sealed bundle is cut from a sealed log (F4-26)
  by the seals alone: `log.jsonl` holds exactly the records its keys open, and
  `withheld.json` carries the keys. From the deployment's seal secret *S*, `key(all) =
  HMAC-SHA-256(S, "fidb/2 all")`, a lineage's `key(X) = HMAC-SHA-256(S, "fidb/2 lineage\n"
  ‖ X)` and its `line(X) = HMAC-SHA-256(key(X), "fidb/2 line")`; a tag of key *k* at record
  *n* is `HMAC-SHA-256(k, "fidb/2 seal\n" ‖ canonical([log, n]))`. Whose a record is, when
  it is written:

  | Records | Whose | Seal |
  |---|---|---|
  | the charter's; approvals of a charter or a suspension | all | `tag(key(all))`, a pad |
  | a lineage's versions and their events; its `amend` tickets, with what decided and executed them; approvals of its versions and revocations | the lineage's line | `tag(line(X))`, `tag(key(P))` (*P* the lineage it was issued under; *X* for a root) |
  | a lineage's sessions; its other tickets, with what decided and executed them | the lineage | `tag(key(X))`, a pad |
  | a refused submission that names no subject | no one | two pads |

  A pad is a tag under a key only *S* derives, so every seal is two tags that look alike:
  a withheld record's seal says nothing of its kind, its lineage or its depth, and since a
  tag depends on the record's place, no two records share one. A bundle of lineage *R*
  holds `key(all)`, `key(X)` of *R* and of every lineage below it, and `line(A)` of every
  lineage above it: never a key of a lineage beside it, nor the `key` of one above it. V10
  holds, besides the anchors:

  - the keys are the log's: `key(all)` makes a tag of record 1's seal, and each lineage's
    key (its `line`, for a lineage above) a tag of the seal of the record that issued its
    first version;
  - the keys are complete: one of each lineage the manifest names and of each lineage
    above it, and no lineage the bundle shows issued below one of its lineages is missing
    from them (a child's first version carries its parent's tag, so a parent's bundle
    finds every child);
  - every record `log.jsonl` holds carries a seal its keys open, and its anchor the same
    seal;
  - **no withheld record's anchored seal is one its keys open.** One that is names the
    lineage it belongs to, and fails (exit 8).

  So an exporter that holds every key and signs the manifest still cannot withhold a record
  of the lineage's own, whether or not it left a trace in the ledger, the receipts or the
  chains: its seal was written with it, and its anchor vouches for the seal. The seals are
  honest because the service wrote them; `fiduciary verify` with the seal key configured
  holds every record's seal to whose the record is.

- **F9-8.** *Added in 1.10.0.* **Delivery receipts.** The bundle carries every delivery
  receipt whose action receipt it carries. One a relay's settler wrote has no ledger
  anchor: it is inside the bundle when it precedes, in the receipt log, every receipt
  anchored after the cut. `keys.json` then names the relay keys that attested one
  (`relays`), and only then, so a bundle without a delivery keeps its bytes. V5 checks
  each delivery receipt's signature, inclusion, binding to its action receipt and relay
  attestation (`docs/BUNDLE_FORMAT.md` §3.5); the console's in-browser checks do the same
  with Web Crypto, as part of V5.
- **F9-9.** *Added in 1.10.0.* **A system's log against a bundle.**
  `fiduciary reconcile-actions <bundle> <export> --charter <digest> [--keys <file>]
  [--format F] [--actor A]... [--substrate S]...` matches a system of record's export
  (each format `agentgov reconcile-actions` reads: Stripe's events, SendGrid's events, a
  records log, a Kubernetes audit log, FHIR AuditEvents, GitHub's audit log) against the
  receipts the bundle carries, with no other file from the deployment. The bundle is
  verified first; its receipts are used only when V1, V2 and V5 pass, and another
  failing check (a break-glass act's V7) is reported beside the match. Exit 0 when every
  action in the export is explained by a receipt; 1 when one is not, or the bundle's
  receipts cannot be relied on; 2 on a usage error.

- **F9-10.** *Added in 1.11.0.* **What a bundle may not leave out.** The manifest is
  signed by the service key (V9), and `export-bundle` refuses to export without its
  signer. The cut entry is in the bundle, proven, and is the anchor of record `to` with
  its hash (V6), so a range cannot end before the checkpoint it is held to. Every action
  receipt an escrow chain in the bundle names (Interlock writes `; receipt <id>` into the
  note of the record a plan settles on, before it issues the receipt) is in the bundle
  (V5). One left out is named by its record, and so is one never issued, when the
  process that committed the plan stopped first. The exporter carries an action receipt
  when it carries the escrow record the receipt settles, wherever the receipt's own ledger
  anchor falls, so an honest export of any prefix of the log holds them together. Each
  line of `log.jsonl` is its record's canonical bytes (V1). The container is read as the
  exporter writes it, header by header (`docs/BUNDLE_FORMAT.md` §1): a sparse, pax, GNU or
  link entry is unreadable (exit 2), so no member unpacks to more bytes than the bundle
  holds, and the console's in-browser checks read the container by the same rules, and
  check the manifest's signature, the ledger entries anchors are read from (each entry's
  hash, its inclusion, the checkpoint's signature, and the cut), and the receipts an
  escrow chain names.

## 9.3 `fiduciary verify-bundle`

```
fiduciary verify-bundle acme-support.fidb --charter <pinned digest> [--keys keys.json] [--witness <key>] [--skew <seconds>] [--json] [--report <path.html|path.md>]
```

The auditor supplies the charter digest, from outside the bundle. Principals' keys are the
charters' own, and the pinned digest vouches for them. The service, ledger checkpoint,
receipt, runtime and operator keys are not in any charter: the auditor pins them with
`--keys`, and `keys.json` must agree with what is pinned (V1). A role left unpinned is
verified under `keys.json`'s key, and the report says it is the exporter's statement.

| Check | Holds when | Fails as | Exit |
|---|---|---|---|
| V1 schema | every member parses strictly (F3-1) and matches its manifest digest; each log line is its record's canonical bytes (1.11.0) | `malformed` | 3 |
| V2 charter | the chain from the pinned digest verifies: approvals, quorums, suspensions | `authority` | 5 |
| V3 lineage | versions link; each issued version carries its quorum; each derived one is ⊑ its parent in force; no equivocation; terms nest | `authority` / `monotonicity` | 5 / 6 |
| V4 compiled policy | `compile` over the bundle's documents gives the compiled digest each `mandate.bound` names, and every receipt meets F6-7, and F6-8 when the manifest says the exporter's checker digests are canonical (U-1) | `policy` | 6 |
| V5 receipts | agentgov's `verify_bundle` passes offline for each receipt: signature, inclusion, witness, key schedule; every action receipt an escrow chain names is in the bundle (1.11.0, F9-10) | `signature` / `evidence` | 4 / 8 |
| V6 ledger | each entry's inclusion proof verifies against a checkpoint signed by the ledger's checkpoint key; each memo the other checks rely on is in a verified entry; the cut is in the bundle, proven, and is the anchor of record `to` (1.11.0, F9-10) | `evidence` | 8 |
| V7 completeness | every ledger entry on the footprint, every receipt, and every ILOK1 operator act on the lineage's messages is explained (see below). Anything else is named, and labeled break-glass when its key is declared so. | `ambient` | 7 |
| V8 warrants | each warrant's basis is recomputed (§7.3, §7.4); each is executed once; its intent precedes its `not_after`; each step's evidence matches the resolution's targets, heads and amounts | `authority` / `time` | 5 / 9 |
| V9 records | the FIDU1 log verifies: sequence, links, and signatures under the service key; the manifest is signed, and its signature holds (required in 1.11.0, F9-10) | `signature` | 4 |
| V10 anchors | every FIDU1 record in range is anchored, and every anchor names a record the log holds with that hash | `evidence` | 8 |
| V11 revocation | no receipt of the lineage commits, and no delivery is made, after its revocation's trip sequence. Plans in flight at the trip, by `STAGE_OPENED` order, must show no commit. | `revocation` | 9 |
| V12 ordering | every instant the service wrote agrees with the ledger order of its anchor, within the configured skew | `time` | 9 |
| V13 provenance *(1.16.0)* | every committed plan whose session had read what its version's `provenance` rules name either satisfies them, or ran as the plan a `provenance` warrant approved after the last label entered the session (see below); *(amended in 1.19.0)* every `session.sent` record met its version's outbound rules, judged again from the records, or was refused, and every read past the read budget was withheld | `provenance` | 6 |
| V14 undo *(1.18.0)* | each `plan.undone` record's two lists of change digests are the ones its plan's and its undo's `COMMITTED` records name (`; changes <sha256>`), the undo's admission says `undo of <plan>`, and the undo's digests are the plan's with before and after swapped; every plan that committed as an undo has its record | `undo` | 6 |

For V7, an act is explained when it traces to one of:

- a bind;
- a plan's settlement, traced to its receipt;
- a session's metered call;
- a recovery or extension record;
- a warrant's step;
- *(added in 1.14.0)* a plan an in-process tool made, under a version whose
  `tools.statements` is `"any"` (F4-11), listed in a note;
- *(added in 1.15.0)* a coding session's promotion (interlock 1.7.0, `interlock promote
  <session>` on the escrow chain), under a version whose `tools.statements` is `"any"`,
  listed in a note with the session's name (F4-12d);
- *(added in 1.18.0)* an undo (`undo of <plan>` on the escrow chain), which V14 holds to its
  `plan.undone` record.

For V8 *(amended in 1.18.0)*, an `undo` step's evidence is the undo's `COMMITTED` record in
the escrow chain and a `plan.undone` record whose `why` names the warrant.

The other exit codes:

- exit 0 is a pass;
- exit 1 is a usage error;
- exit 2 is a bundle the verifier could not read.

For V13 *(added in 1.16.0)*, the verifier reads what the session had read from the signed
records, never from the engine's word: for each plan an action receipt shows committed, it
finds the session by the receipt's `authority.trajectory_id` and `session.opened`, takes
every label that session's `session.labeled` records gave it at or before the plan's
admission, takes the kinds the receipt measured and the sinks its tool binding sends to,
and runs the version's own `ProvenanceGate` over them. A plan the gate would refuse must
be the proposal of a `provenance` ticket (by the plan hash its admission recorded) with an
`accept_repair` warrant formed at or after the latest label. A `quarantined:<tool>` label
must come from a binding whose reader's lineage, in the bundle, allows no table and no
sink. The note says how many committed plans were made after a labeled read, and how many
of those ran as approved.

*Amended in 1.19.0.* For each session with `session.read` or `session.sent` records, V13 takes
the version the session opened under and judges each record again, in order, from the records
alone (F8-14): the labels its `session.labeled` records gave it, the digests its `session.read`
records tracked, and each send's destinations, bytes, matched digests and the sinks its binding
names. A send recorded `allowed` that the rules refuse fails; so does a read `served` past the
read budget, `shadow` under a version that enforces, a send whose labels are not the session's,
and a matched digest no earlier read tracked. The note counts the sends judged and refused, and
says that only exact values are seen.

*Amended in 1.21.0.* Each `session.remembered` record must carry the exact labels its session
held, and every `session.labeled` record citing an in-bundle `session.remembered` record must share
a fingerprint and carry an introduced label present in that record (`_v13_memory`, verified in both
Python and browser `verify.js`). Both runtime log clocks (`Log.now`) and commit holds tolerate
backward host clock steps (preserving V12 order) and voided stale holds (preserving V6 conservation).

A failing run prints every check, not only the first that fails. It exits with the code of
the first failing check in the order V1 to V14.

- **F9-4. Reports.** `--json` prints, in place of the text, an attestation
  (`fiduciary-attestation/1`, `fiduciary.attest`): the verdict, exit code and every
  finding exactly as the checks reported them; each check's statement of what it proves and
  the controls its evidence bears on (the OWASP Top 10 for Agentic Applications 2026, SOC 2
  common criteria, the EU AI Act's Articles 12 and 14); and a summary of what the bundle
  holds, read from members V1 already held to their digests. `--report` writes the same
  attestation as a self-contained HTML console that makes no network request, or as
  Markdown. Neither decides anything, and neither changes the exit code: a report that
  cannot be written is a usage error (exit 1), checked before the bundle is read where the
  path's kind is wrong. The mapping supports an assessment; it is not a certification.
  *(Added in 1.1.0.)* *(Amended in 1.7.0:* the console also verifies a bundle dropped on it,
  with the browser's own Web Crypto (F10-23), and, hosted over HTTP, fetches a bundle beside
  it when the reader asks; it asks nothing else of any network, and asks a console only
  when that console served it.)

  The controls come from control-framework packs, one data file each in
  `fiduciary/frameworks/`: OWASP ASI 2026, SOC 2, the EU AI Act, HIPAA (45 CFR 164),
  21 CFR Part 11, ISO/IEC 27001:2022 Annex A, NIST SP 800-53 Rev. 5, SOX IT general
  controls and GDPR. A pack names its controls, the checks whose evidence bears on each,
  and, where the bundle alone is not enough, a limit. The attestation's `mappings` member
  records every pack applied by the SHA-256 of its canonical JSON, a digest over them all,
  and the disclaimer that the mapping is not a certification. A pack is read only by the
  attestation: it never reaches a check, a finding or an exit code, so changing or
  removing one changes no verdict. *(Amended in 1.2.0.)*

- **F9-3.** `verify-bundle` needs no network and no database. Beyond the standard library,
  it imports only `fiduciary`, `interlock` and `agentgov`. The format is specified so that
  an implementation in another language needs nothing else. `vectors/fidu1/` holds valid
  and invalid documents, records and bundles; each invalid one names the check and exit code
  it must fail with.

## 9.4 Time

Every claim about order is a claim about AgentGov ledger sequence:

- each FIDU1 record's anchor;
- each receipt's `anchors.agentgov`;
- each escrow record's `agentgov_sequence`.

As ESCROW_SPEC §3.4 shows, an anchor proves a lower bound: a record cannot predate the head
it names. The anchor written after it in the ledger is an upper bound. Instants inside
documents are the writer's claim. They are held to that order within a skew (V12), and
never trusted alone.

---

# 10. Architecture of `interlock-fiduciary`

## 10.1 Components

| Component | Module | Does | Writes |
|---|---|---|---|
| FIDU1 | `fiduciary.fidu1` | Encoding, envelopes, domains; signing and verifying through agentgov's signers; strict parsing | — |
| Documents | `fiduciary.documents` | `Charter`, `Mandate`, `ToolBinding`, `Ticket`, `Approval` and `Warrant`, as frozen dataclasses with `to_json` and `from_json` | — |
| Order | `fiduciary.refines` | `refines(child, parent)`: the §5.2 table as code | — |
| Compiler | `fiduciary.compiler` | `compile`, `CompiledMandate`, and fiduciary's three checkers | — |
| Log and store | `fiduciary.log`, `fiduciary.store`, `fiduciary.sqlite`, `fiduciary.postgres` | The FIDU1 log, documents, projections and intake | the log; AgentGov anchors |
| Binder | `fiduciary.binding` | `bind`, rebind, rebase, suspend, revoke, expire | delegations, trips; engines |
| Escalation | `fiduciary.escalation` | Tickets from triggers; intake; quorum; warrants; rules | tickets, warrants |
| Executor | `fiduciary.executor` | Two-phase execution, and `resolve` | ILOK1 operator records; ledger entries; extension records |
| Bridge | `fiduciary.bridge`, `fiduciary.mcp` | Sessions, tool bindings, and the MCP server and proxy | sessions; plans, through the engines |
| Bundle | `fiduciary.bundle` | `export_bundle`, `verify_bundle` | bundles |
| Service | `fiduciary.service`, `fiduciary.cli` | `fiduciary serve`: the binder, escalation, executor, settler, intake and bridge under one supervisor | health; metrics |

## 10.2 Stores: SQLite and PostgreSQL

Both stores hold the same tables and enforce the same rules, and every test runs on both.

| Table | Holds | Written by |
|---|---|---|
| `documents` | digest, type, canonical bytes | the service; insert only |
| `log` | `(log, seq)`, hash, prev, kind, record bytes | the service; append only, at `head + 1` with `prev = head` |
| `intake` | submitted approvals as received; untrusted | the intake role; insert only |
| `mandates`, `tickets`, `approvals`, `warrants`, `executions`, `scopes`, `sessions` | projections of the log | the service, in the same transaction as the record each follows from |

- **F10-1.** The log is the truth, and the projections follow from it. `fiduciary verify`
  folds the log and compares the result with the projections. A difference means a
  projection was edited around the service, and `verify` names it.

  A service keeps the state it has folded from the log, not the records, and folds only
  the records appended since. It reads from the record its state ended at, which must be
  the one the store holds there, and the first new record must follow it, by sequence and
  hash; a log that is not so is read again whole. A state once read never changes: what
  follows is folded into a copy. The state answers each question a decision asks (what is
  open, what is unexecuted, who decided what) from an index, so a turn of the service
  costs what is due, not what the log holds. `verify` and `verify-bundle` read
  everything, every time. *(Amended in 1.0.0: before, a service folded the whole log
  for each question: a turn, and each tool call, took time in proportion to the log.)*
- **F10-2.** The database enforces append-only:
  - On PostgreSQL, the service role adds to `documents` and `log` only through functions
    that check the link and the sequence. No role may `UPDATE` or `DELETE` either table.
  - On SQLite, triggers refuse both.

  An owner who writes around this produces a log that does not verify, or one that disagrees
  with its anchors (V9, V10).
- **F10-3.** The database holds no secret. Keys live in files beside the configuration, or
  in key services named by `[signers.<name>]`, as interlock's do.
- **F10-4.** There are three roles:
  - `fiduciary_service`: appends to the log, and writes the projections.
  - `fiduciary_intake`: inserts into `intake`, and nothing else.
  - `fiduciary_audit`: reads.

  The principal API connects as intake. It can submit an approval, but cannot record one.
  The service verifies each submission, then records it (`approval.recorded`) or refuses it
  (`approval.refused`).

- **F10-18.** A store upgrades in place. Its `meta` row names its schema version: 1 (0.1),
  2 (0.2), 3 (0.3) or 4 (0.4 to 1.x). Opening an older store with a later release adds what
  that release's schema has (tables, functions, grants), and raises the version, in one
  transaction; a newer store than the release is refused. Records are FIDU1 and never
  change: the log a 0.x release wrote verifies under 1.x, its projections fold as they did,
  and its lineages export bundles that verify. *(Proven by stores each 0.x release wrote
  itself, `tests/upgrades/`, on SQLite and PostgreSQL. A plan that 0.2 or 0.3 committed,
  before the bridge existed, is named by V7: no pinned tool's call admitted it.)*

## 10.3 Concurrency

- **F10-5.** Each FIDU1 log has one writer at a time.
  - On SQLite, that is `BEGIN IMMEDIATE`.
  - On PostgreSQL, it is an advisory lock on the schema, taken by every write transaction
    and held to its end.
  - Every decision is taken from the state read under that lock, in the transaction that
    writes its records: what it read is still the head when it writes. A turn with nothing
    to write takes no lock: it reads first, and locks only for what is due. *(Amended in
    1.0.0. The binder's `bind`, `issue`, `revoke` and `expire` read their state before the
    lock, so two processes could both expire a lineage; and every idle turn of the intake
    took the lock once per submission ever received.)*
  - In a cluster, one node leads the writer role (interlock's `cluster.Leadership`). A node
    that is gone loses the role when the database ends its session.
- **F10-6.** Locks are taken in one order:
  1. the FIDU1 writer;
  2. an engine's stage;
  3. the interlock operator log's claim;
  4. the outbox's rows;
  5. AgentGov's writer lock.

  No step takes an earlier lock while holding a later one. AgentGov's transaction wraps only
  the ledger calls of one step (§7.6, `reset`), never a call to another system.
- **F10-7.** An engine stages one plan at a time (interlock), and a lineage has one engine.
  Sessions of one lineage queue for it, and their plans are adjudicated in arrival order.
- **F10-8.** Executions of different warrants run concurrently. If two touch the same
  message, interlock serializes them: each acts only at the head its operator intent signed,
  so the second is refused.

## 10.4 Crash points

The service has named checkpoints, as interlock's operators and settler do: `raised`,
`recorded`, `formed`, `intent`, `acted:<n>` (after each step) and `applied`. The crash
tests:

1. run the service as a child process;
2. kill it at each checkpoint, for every resolution class, on both stores;
3. restart it.

They require:

- **F10-9.** `resolve` reaches the one correct terminal state from what the systems hold.
- **F10-10.** Exactly once: no warrant has any of these twice:
  - an ILOK1 intent naming it;
  - a ledger entry naming it for one step;
  - an extension grant;
  - a commit of its proposal.
- **F10-11.** Nothing is lost:
  - an approval in `intake` before the crash is recorded or refused after it;
  - a ticket raised before the crash is still open after it, or has lapsed by its deadline.

## 10.5 Configuration

```toml
# fiduciary.toml
database   = "postgresql://fiduciary_service@db/acme"  # or a SQLite path
ledger     = "postgresql://fiduciary_service@db/agentgov"  # the deployment's AgentGov ledger
interlock  = "interlock.toml"                          # the deployment fiduciary drives
in_process = "no"                                      # or "tool-calls-only" (F8-10)

[binding]
tools      = ["tools/refund.json", "acme.tools:lookup"] # tool bindings: files or module:name
directives = ["directives/stop-retrying.txt"]          # keyed by the SHA-256 of their bytes
chains     = "chains"                                  # each lineage's <mandate_id>.chain

[charter]
file   = "charter-v1.json"
digest = "<sha256 of charter version 1>"               # the root of authority

[service]
signer = "kms-fiduciary"                               # [signers.<name>], or key = "service.key"
seal_key = "seal.key"                                  # 1.4: a sealed log (F4-26, F9-7), 32+ bytes in hex

[executor]
key    = "executor.key"                                # an [operators.keys] key; AWS KMS only with U-2
log    = "operators.ilok1"                             # else interlock.toml's [operators] log
outbox = "postgresql://interlock_admin@db/acme"        # the outbox, as the installer (or the SQLite file)

[runtime]
records = "runtime.jsonl"                              # the ILOK1 log of recovery and extension records
key     = "runtime.key"                                # AWS KMS only with U-2

[receipts]
log    = "fiduciary-receipts.jsonl"
signer = "kms-receipts"                                # ARC1 1.2 signs digests: any key service

[bridge]
http         = "127.0.0.1:8765"
skew_seconds = 5

[bridge.handlers]                                      # each passthrough tool's implementation
lookup_order = "acme.tools:lookup_order"

[bridge.agents.support-desk]                           # whom `fiduciary serve` opens sessions for
mandate      = "<mandate_id or subject scope>"
tenant       = "acme"
token_sha256 = "<sha256 of the agent's bearer token>"  # the digest only: no secret (F10-3)
max_sessions = 4

[serve]                                                # seconds
every_seconds = 1                                      # a turn of the writer and the executor
triggers_seconds = 10                                  # the outbox read for held and dead messages
settle_seconds = 5                                     # deliveries receipted
idle_seconds = 900                                     # a silent bridged session is closed
drain_timeout_seconds = 30
restart_min_seconds = 0.5                              # a failed part backs off from here,
restart_max_seconds = 30                               # doubling to here

[metrics]
listen = "127.0.0.1:9465"                              # GET /metrics and /healthz; a private address

[cluster]                                              # PostgreSQL only (§10.7)
node = "fiduciary-0"                                   # or FIDUCIARY_NODE, or serve --node
heartbeat_seconds = 1
session_timeout_seconds = 10

[bridge.pricing.claude-opus-5-5]                       # dollars per million tokens, for models
input = "4"                                            # AgentGov does not price: an allowlisted
output = "20"                                          # model with no price is never called
cache_read = "0.20"
cache_write = "5"
```

The executor reads interlock's operator log under the keyring `interlock.toml` trusts (its
`[operators.keys]`, and the keys its log registered since), and the executor key must be one
of them.

## 10.6 Command line

| Command | Does |
|---|---|
| `fiduciary charter init`, `show`, `propose`, `adopt` | Write charter versions and adopt them |
| `fiduciary mandate draft`, `check`, `diff`, `compile`, `propose`, `issue`, `bind`, `derive`, `amend`, `revoke`, `expire`, `show` | Manage mandates. `check` runs `refines` against the parent. `compile` prints the compiled policy and its digest. `derive` signs a child with the service key and issues it. `amend` issues an approved version through the binder (§6.4). `expire` ends every lineage past its term. |
| `fiduciary tool digest <module:binding>` | Print a binding's digest, for pinning: a file, or `module:name` (a binding `fiduciary.Tool` built in code) |
| `fiduciary approve <ticket or document> --key <file>` or `--signer <name>` | Sign an approval on the principal's own machine, from the rendered bytes. Needs no database credential. |
| `fiduciary tickets list`, `show [--out FILE]` | Show open tickets and their evidence, rendered as F7-3 requires. `--out` also writes the ticket's signed bytes, for `fiduciary approve FILE` on a principal's own machine. *(Amended in 1.10.1.)* |
| `fiduciary warrant show`, `fiduciary resolve` | Inspect warrants; resolve interrupted executions |
| `fiduciary serve [--node N] [--bridge HOST:PORT] [--metrics HOST:PORT]` | Run the service under a supervisor (§10.7): the writer (binder, intake and bridge), triggers, settler, executor and metrics, alone or as a node of a cluster. `SIGHUP` opens every key again; `SIGTERM` drains and stops. |
| `fiduciary mcp serve`, `proxy` | Run the MCP bridge: one session per process, over stdio, or Streamable HTTP with `--http HOST:PORT` (`--token-file`, `--tls-cert`, `--tls-key`). The process also judges the intake and executes the warrants formed, since it holds the quotes and proposals they name (F7-14). |
| `fiduciary export-bundle`, `verify-bundle`, `verify` | §9, and live verification of the store. `verify-bundle --json` and `--report` write the attestation (F9-4). |
| `fiduciary reconcile-actions <bundle> <export> --charter D [--keys F] [--format F]` | Match a system of record's own log against the receipts a bundle carries (F9-9). *(Added in 1.10.0.)* |
| `fiduciary init --out DIR [--name N] [--principal NAME]... [--mcp -- COMMAND]` | Write a deployment ready to run, governing an MCP server's tools by their annotations (§10.10). *(Added in 1.8.0.)* `--solo` writes one of one principal (`owner`), who adopts the charter and issues the mandate alone, into `.fiduciary/` unless `--out` names another directory, with a `.gitignore` that keeps it all out of version control; its mandate admits plans built by code in the process (`tools.statements` `"any"`, F4-11) and is in force for a year. `--shadow` issues the mandate in shadow mode (F4-12c). *(Amended in 1.14.0.)* |
| `fiduciary init --claude-code [--shadow] [--principal NAME]...` | Write a deployment for coding sessions on the Git repository the command runs in (F4-12d): its current branch, moved by fast-forwarding the developer's checkout; a mandate that admits a session's plan (`tools.statements` `"any"`) and lets it create, change and delete files in the `docs`, `other`, `src` and `tests` path classes, at most 200 at once; Claude Code's hooks and sandbox in `.claude/settings.local.json`; and `.fiduciary/` and that file in `.git/info/exclude`. Solo unless three principals are given. *(Added in 1.15.0.)* |
| `fiduciary hook claude-code` | Answer one Claude Code hook event, read as JSON on stdin: `WorktreeCreate` opens a session and prints its worktree, `SessionStart` says how it ends, `PreToolUse` refuses an edit outside it, `Stop` judges it against the mandate and keeps the agent working when it would be refused, `SessionEnd` and `WorktreeRemove` promote it. *(Added in 1.15.0.)* |
| `fiduciary solo enforce`, `solo add-principals NAME NAME [--enforce]` | Change a solo deployment with the owner's key alone: issue the next mandate version enforced; or adopt a second charter version naming the owner and two more principals (keys written for them), and issue the next mandate version with the three as its roster, two of three to grant and one to take away. After that, neither applies. *(Added in 1.14.0.)* |
| `fiduciary shadow report [--mandate ID] [--top N] [--json]` | Read each lineage's escrow chain, verified as it loads: the plans staged, committed and refused, each check that would have refused a plan with the tools whose plans they were, and the largest changes measured. *(Added in 1.14.0.)* |
| `fiduciary notify [--once] [--test WEBHOOK]` | Deliver each `[notify]` webhook's notices from its cursor, or send one test notice (§10.9). *(Added in 1.8.0.)* |
| `fiduciary console [--dir DIR] [--deployment FILE] [--listen HOST:PORT] [--accept-approvals] [--sandbox]` | Serve the console on loopback (§10.8): the approvals desk, votes the principal signs in the browser, the bundle verifier and, with `--sandbox`, the demo industries in scratch. `fiduciary demo --serve` serves the same console over the run, its deployments read and never written. *(Added in 1.7.0.)* |
| `fiduciary demo [--out DIR] [--report DIR\|FILE] [--serve [HOST:PORT]] [--open] [--live]` | Stand up a deployment of its own in a new directory and play seven acts against it and against an input gateway of Cedar policies (`cedarpy` with the `cedar` extra; otherwise a built-in evaluator of the same policies, which says so): a discount whose trigger collapses an order's total, a dispute flag whose trigger reaches four tenants, fifty sub-agent sessions against one lineage's window and a child wider than its parent, a relay killed between the vendor's answer and its record, a held message released on a 2-of-3 warrant, a break-glass release outside any warrant, and both bundles verified with sockets refused and scanned for every row, payload, prompt and secret the deployment holds. Writes the console (`dashboard.html`), both bundles, the attestation and a `fiduciary.toml` the other commands open. Exit 0 when the bundle before the break-glass act verifies, the one after it exits 7, and nothing planted is found; 1 otherwise; 2 on a usage error. `--live` puts a Claude model in front of the first act, reading `BENCHMARK_API_KEY` only, metered and stopped at `--max-cost`. *(Added in 1.1.0.)* `--domain` picks the industry: `fintech` (the default, the acts above), `healthcare`, `sre`, `supply-chain` or `saas`, each a deployment of its own on the same engine with its own schema, triggers, mandate, principals and break-glass key, playing the same arc in seven acts; or `all`, fintech in the directory and each pack in a subdirectory named for it, behind one console that switches between them. Every console opens on an overview: the industries, which ran, what in the engine refused what (counted from the measured plans), the measurement classes, and the acceptance matrix interlock recorded. The exit code covers every industry run. `--live` puts the model in front of fintech's first act and each pack's second (its hidden cascade), each act stopped at `--max-cost`; the other acts replay. *(Amended in 1.2.0.)* `--domain coding-agent` stages on Git, not SQL: a bare repository with a code-generator hook, staged and committed by interlock's Git substrate (`interlock.git_substrate`, interlock 1.1.0), with the deployment's SQLite file as its control database (outbox, inbox, windows). Its acts are a fix committed as one commit at the measured head; one edit that the hook turns into 36 files; an injected workflow edit and a deleted test; a teammate's push while a change is staged, which leaves the change uncommitted and is named by reconciliation; a dependency bump that commits only with CI's signed result for its exact bytes (F8-2), and only the part that passes, on a 2-of-3 `accept_repair` warrant at the head the maintainers reviewed; and an administrator's hotfix through the deployment's own engine, outside any session, which V7 names offline. The pack runs where the installed interlock has the Git substrate and is left out where it does not. Its `interlock.toml` names `substrate = "git"`, and its `fiduciary.toml` opens the deployment as every other's does. A live act's model calls never take it past `--max-cost`: each turn may write only the output tokens that what is left of the cap buys after the turn's input tokens, which the API counts (or the request's size bounds, where it cannot count them). *(Amended in 1.3.0.)* Each deployment's relays settle what they delivered, so the outbox holds a delivery receipt (interlock's ARC1-delivery) for each request. In fintech, supply chain and SaaS, whose effects are requests only, the vendor keeps its own log (Stripe's Events API, an EDI partner's records, SendGrid's Event Webhook), written to `audit/`. The break-glass act adds a change made in the vendor's own tools, and the audit act reconciles the log against the delivery receipts with `agentgov reconcile-actions` (interlock-agentgov 1.3.0). It matches every request the deployment made and names the one it did not. `--keep` with a recorded run rewrites the scenario titles and the console from their current wording and leaves the recorded model calls as they were. *(Amended in 1.9.0.)* `--replay [RECORDING]` plays every scenario again on the installed engine, fresh, and where a recorded model worked a scenario, its recorded turns choose the calls (`fiduciary.demo.replay`): a stand-in client returns each recorded turn, the session meters it from its recorded usage, and nothing is sent anywhere. RECORDING is a `fiduciary-recording/1` file, or a run `--live` wrote; with none, the claude-opus-5-5 recording that ships with fiduciary. A recorded call to a tool the engine no longer offers, with arguments its schema no longer takes, or whose outcome differs from the recorded one, stops the replay (exit 2): the model's later turns no longer follow. Each replayed act records when its turns were recorded, the ids the engine minted afresh, and every tool result the engine words differently with the same outcome. A live run records each turn's usage, so it is a recording itself. The audit act reconciles each system's log against `after.fidb` alone (F9-9), and `--domain coding-agent` is accepted. *(Amended in 1.10.0.)* `--domain workspace` stages on a directory with interlock's filesystem substrate (`interlock.filesystem`, interlock 1.5.0) in `swap` mode: a config edit swapped in as one new version, a renderer hook that turns one edit into 25 files (refused), a token appended to `.env` and a deleted script (refused by path class), an engineer's hand edit to the live version that refuses the commit, a production rollout held for 2 of 3, and a staging rollout released with the break-glass key. `--domain service-desk` stages on a JSON REST API with interlock's REST substrate (`interlock.rest`, on `interlock.sim.rest`): a ticket triaged on its ETag, an escalation whose automation the read-back undoes (`compensated`), another account's ticket and an oversized credit refused, a human's edit in the desk that refuses the write, a goodwill credit held for 2 of 3, and a credit preview released with the break-glass key. Both play scripted calls: the shipped recording has no take of them, so `--replay` costs nothing there too. The console is a workbench: one workflow at a time, picked from eight in six families, its scenarios in a rail beside the one open, and its mandate and lineage, its warrants and operator log, and its offline proof each on a tab; the overview, the measurement ladder and what each check refused are on a view of their own (`#/how`). Every view has a route (`#/run/<workflow>/<tab>/<scenario>`). *(Amended in 1.12.0.)* |

## 10.7 The service

`fiduciary serve` runs each part as a service of interlock's supervisor. Each part's step
runs on a thread of its own. A step that raises closes the part, which opens again after an
exponential backoff (`restart_min_seconds`, doubling to `restart_max_seconds`). `SIGTERM`
drains each part once and closes them in order. `GET /healthz` answers 200 while every part
runs (or stands by), and 503 otherwise, with each part's state, steps, failures and
counters, the roles this node leads, and the bridge's address. `GET /metrics` exports
interlock's per-part metrics and fiduciary's: the log's records, lineages by status,
tickets by status, warrants by execution, the intake pending, sessions open, and records
written by part. Every label comes from a closed set: never a lineage, a tenant or a key.

| Part | Does, each turn | Where, in a cluster |
|---|---|---|
| `writer` | Holds the node's engines (and their chains), guards, recoveries, runtime log and the HTTP bridge's sessions. Brings its engines up to the log (§6.4); lapses what is due and judges the intake; expires lineages past their term; executes the formed warrants only it can (below); anchors what the ledger missed; closes idle sessions | the writer role's node |
| `triggers` | Raises `held` tickets for scopes with held messages, and `dead` tickets for dead messages (§7.1), over the lineages in force. A message a live ticket names (open, or warranted and not yet executed) raises nothing | beside the writer |
| `settler` | Interlock's settler over each lineage's chain and receipt issuer: delivery receipts (§9.1) | beside the writer |
| `executor` | `resolve()` (F7-13), then every formed warrant that touches only interlock and AgentGov | the executor role's node |
| `metrics` | `/metrics`, `/healthz`, and a sample of the log | every node |

- **F10-12.** A warrant is executed where what it needs is. An `accept_repair` stages on the
  lineage's engine, an `amend` rebinds it, and a `grant` or `decline` answers a quote the
  lineage's guard holds (adopted from the runtime log where Interlock adopts quotes, U-3)
  and writes the answer to the runtime log, whose one writer is the writer's process. These
  are executed by the writer. Every other
  resolution is executed by the executor. Either way, the warrant's claim keeps it to one
  execution (F7-12).
- **F10-13.** The bridge opens sessions for the agents `[bridge.agents]` names. An agent
  presents a bearer token whose SHA-256 the configuration holds. Each `initialize` without
  an `Mcp-Session-Id` opens a session of its own, up to `max_sessions`, and is answered
  with its id. `DELETE /mcp` with the id ends it. A session silent for `idle_seconds` is
  closed. A token that opens nothing is refused with 401, a lineage not in force with 403,
  and an agent at its bound with 429.
- **F10-14.** `SIGHUP` opens every key again, from the files and key services the
  configuration names now, and swaps each in place. The engines and the sessions keep
  running. The service, runtime and receipt keys may not change: the log, the runtime
  records and the checkpoints are each verified under one key. A reload that names another
  such key is refused, and the service keeps the keys it has. The executor key may rotate,
  to any key interlock's operators trust. The agents are read again: the sessions of an
  agent no longer named, or named with another token, are closed.

**A cluster** (`[cluster]`, PostgreSQL only) is several `fiduciary serve` processes over one
store and one ledger. Each is a node, joined through interlock's `cluster.ClusterNode`: its
session holds the node's advisory lock for the process's life, and the roles it leads.

- **F10-15.** One node leads `fiduciary-writer`; the writer, the triggers and the settler
  run there. One node leads `fiduciary-executor`; the executor runs there, on connections of
  its own and a binder with no engines. A node on standby holds no chain, no runtime log, no
  receipt log and no listener: the writer opens them when its node takes the role, and lets
  go of all of them the moment the node does not lead it.
- **F10-16.** A node is gone when the database ends its session: at once when its process is
  killed; after `session_timeout_seconds` of silence when it freezes. Every connection a
  node opens is named for it (`interlock-<part>@<node>`). At each heartbeat, every other
  node ends each connection, to the cluster's database, of a node whose lock no session
  holds. So a transaction a frozen node holds the writer's lock in, and a warrant's claim
  it holds, end then. Its connections to other databases (the back office) end their
  transactions once idle for the same bound.
- **F10-17.** Leadership decides which node works, never what keeps the work correct. Every
  decision is taken under the writer's lock (F10-5), and every execution under its warrant's
  claim, which the executor confirms before each act. A node that thaws mid-step finds its
  connections ended and its claim gone, and acts no more. What it left is resolved from what
  the systems hold (F7-13).
- **F10-19. What a frozen node delays, and what bounds it.** The escrow chains, the runtime
  log, the receipt log and the operator log are files. Each has one writer at a time, held
  by an advisory lock beside it for the writing process's life, and no database can fence
  a file. So:
  - The files are on storage every node reaches, whose advisory locks every node's kernel
    honors: a local filesystem, when the nodes are processes of one host, or a network
    filesystem whose locks hold across hosts (NFSv4's). Never a copy on each node: two
    writers of one chain would fork it.
  - A frozen writer keeps the files' claims until it thaws or dies. Killed, it lets go of
    them with its process, at once. Thawed, it finds its session ended at its next
    heartbeat or write, and lets go of everything before its next turn (F10-17).
  - Meanwhile the node that took the writer role leads it, and waits for them. Each turn
    it asks for the files again; it stays healthy (`/healthz` 200, its writer `running`,
    counting `claims_held`), serves no session, and logs once which process holds them.
    It never backs off, so it takes them up within a turn of their release. A writer whose
    opening fails part-way lets go at once of the chains it had opened.
  - Nothing is written twice: the frozen node's database transactions are ended at the
    session timeout (F10-16), and what it left is resolved from what the systems hold
    (F7-13).
  - The deployment bounds the delay: a supervisor (systemd's watchdog, Kubernetes'
    liveness probe) that asks each node's `/healthz` with a timeout, and kills a node that
    does not answer. A frozen process answers nothing; the node waiting for it answers 200.

  *(Amended in 1.0.0: before, a new leader failed its writer's turn on a file
  claimed elsewhere, backed off up to `restart_max_seconds`, and answered 503, inviting a
  supervisor to restart the one healthy node; and a writer whose opening failed part-way
  held the chains it had opened until they were collected.)*

## 10.8 The console

*Added in 1.7.0.* `fiduciary console` serves, on loopback, a web console over the
deployments a directory holds (each `fiduciary.toml` in it and one level down, or those
named): an approvals desk, the bundle verifier, and, with `--sandbox` or under `fiduciary
demo --serve`, a scratch deployment of each demo industry (`fiduciary.control`,
`fiduciary.demo.sandbox`). The same page, written to disk, works with no console behind it.

- **F10-20. The console decides nothing.** It reads each ticket from the deployment's log,
  rendered from its signed bytes, beside what bears on it: the receipt a refusal cites
  (what was measured, on what substrate, at which rung of the measurement ladder, how many
  rows, tables and tenants), and a held message's outbound payload, read from the outbox
  and shown with whether its SHA-256 is the `payload_hash` the ticket signs. It never
  holds a principal's key and never writes a deployment's log. A vote is an approval the
  principal signs: the console drafts it and returns its signing input (§3.4), which the
  browser signs with the principal's key file, read in the page and never sent, or
  `fiduciary approve` signs. The console checks the signature under the key the charter in
  force pins for that principal and, only when started with `--accept-approvals`, puts the
  approval into the intake, as `fiduciary submit` does. The deployment's writer records it,
  forms the warrant and executes it at the heads it pins (§7). The approvals in the intake
  that no record answers yet are shown as such.
- **F10-21. Reading changes nothing.** A SQLite store is read from a copy taken with
  SQLite's backup API; a database with no write-ahead log beside it is opened immutable, so
  no `-wal` or `-shm` file is created either. A PostgreSQL store is read where it stands.
  A recorded run on disk is never changed by the console, the sandbox included.
- **F10-22. The boundary.** The console listens on loopback only; answers only requests
  whose `Host` names its own address; refuses a request another site sends
  (`Sec-Fetch-Site`), except a navigation to its page; takes a write only from its own
  origin, as `application/json` (a bundle as `application/octet-stream`) with the
  `X-Fiduciary-Console` header, which a cross-origin page cannot send without a preflight
  the console never grants; bounds every body (256 KiB, a bundle 64 MiB) and refuses a
  chunked one; serves only its page, bundles, reports and public pins (`pinned-keys.json`,
  `charter.digest`, `attestation.json`), never keys, configurations or databases; and
  answers a failure without its cause.
- **F10-23. The verifier.** A bundle is verified in process, offline, V1 to V14 (§9.3),
  against a charter digest pinned from outside it: a deployment's configured digest and
  its `pinned-keys.json`, or a digest, keys and a witness given with the request; never
  the bundle's own. The page also checks, with the browser's Web Crypto alone, what it can
  without the verifier: the container and each member's digest (part of V1), the hash
  chain and each record's and the manifest's Ed25519 signature (part of V9), and a sealed
  bundle's seals (part of V10). It calls that a partial check, never a verdict.
- **F10-24. The sandbox.** Each sandbox is the demo's deployment, built in a temporary
  directory the console removes when it stops. There, and only there, the console holds
  the principals' keys (the demo's own) and is the writer.

*Amended in 1.8.0* (F10-23): the page's own bundle checks are one module
(`report/verify.js`). It checks each document's path against its digest, the bundle's keys
against pinned keys when the reader gives them, and the ledger anchor of every record in
range. In a sealed bundle, it also checks that no withheld record opens under the bundle's
keys. CI runs the module over every golden bundle, and it must raise no false alarm on a
valid bundle. With the pinned keys, it must fail every bundle the verifier fails on V1, V9
or V10. Each bundle's outcome is recorded in `tests/js/browser_vectors.json`. The desk also
shows each deployment's mandate: its budget, quorums, windows and tables, and every tool
binding it pins, with how a call to it is governed. It also shows the latest receipts
(`GET /api/deployments/<id>/profile`). A notice's link opens one ticket in the desk
(`#/desk?d=<deployment>&t=<ticket>`).

*Amended in 1.9.0* (F10-20): the desk's receipts include delivery receipts (ARC1-delivery,
interlock's relay). Each is shown as the request it delivered: request-only (rung R), on its
sink, with the vendor's reference and status code and the action receipt it is bound to.
The page's appearance was redrawn; its routes, requests and checks are unchanged.

## 10.9 Notices

*Added in 1.8.0.* `[notify]` names webhooks to be told when a ticket waits for a quorum and
when it is decided (`fiduciary.notify`). The `notifier` part of `fiduciary serve` delivers
the notices, and so does `fiduciary notify`.

- **F10-25. A notice is a function of one record.** A notice is made from a
  `ticket.raised`, `warrant.formed`, `execution.applied`, `execution.refused`,
  `execution.abandoned`, `ticket.declined` or `ticket.lapsed` record. It carries the
  record's place and hash, the ticket's id and class, its options and their quorums, its
  expiry, the warrant's id, and a link to the ticket in the console. It never carries a
  payload, a row or the agent's statement.
- **F10-26. At least once, in order, the same notice each time.** Each webhook has a cursor
  (`[notify] state`). The cursor moves past a record only once that record's notice is
  answered `2xx`, and a failure is retried, with backoff, before anything after it. A
  notice's id is a hash of the record's place, the record's hash and the webhook's name.
  So a retry is the same notice, and a receiver keeps it once: Standard Webhooks'
  `webhook-id`, or PagerDuty's `dedup_key`, which is the ticket's. A webhook that has no
  cursor yet starts at the log's head, so the deployment's past is not announced.
  *Amended in 1.11.0:* a redirect is the webhook's answer, never followed. A `3xx` is a
  failed delivery, retried as any other. Before, a `301`, `302` or `303` was followed as a
  `GET` without the notice, to wherever it pointed, and the `2xx` found there moved the
  cursor.
- **F10-27. Signed, or keyed by their receiver.** A `standard` notice is canonical JSON,
  signed under the Standard Webhooks asymmetric convention (`v1a`, Ed25519). The signature
  is by the deployment's notification key (`[notify] key`), which is no other role's key.
  A `slack` notice goes to a Slack incoming webhook, whose URL is the secret. A `pagerduty`
  notice carries a routing key read from the environment. A raised ticket triggers an
  incident, its warrant acknowledges the incident, and its execution, a decline or a lapse
  resolves it. A webhook's URL is `https`, or `http` on loopback.

## 10.10 `fiduciary init`

*Added in 1.8.0.* `fiduciary init --out DIR [--mcp -- COMMAND]` writes a deployment ready to
run (`fiduciary.init`), using the builder that stands up each demo industry.

- **F10-28. Governed by what the server says of each tool.** With `--mcp`, init asks the
  server for `tools/list`, and governs each tool by its MCP annotations:
  - `readOnlyHint` makes a `passthrough` binding (F4-15).
  - `destructiveHint: false` makes a `plan` binding whose one request goes to the server
    through an `mcp` sink, at most once.
  - Anything else makes the same binding, with its operation held (`hold = true`), so each
    call waits for a warrant. MCP's own default for a write is destructive.
  - *(Added in 1.16.0.)* A read-only tool's binding says `trust: "untrusted"` (F4-16b)
    unless the server marks it `openWorldHint: false`: MCP's default is an open world,
    where what a tool returns may come from anyone. The written mandate has no
    `provenance` rules, so the labels are recorded and decide nothing until a version adds
    them.
  - *(Amended in 1.19.0.)* An annotation is the server's claim, which MCP's specification
    says a client must treat as untrusted unless the server is trusted. A tool marked
    `readOnlyHint: true` whose name starts with a write verb, whose description starts with
    one that only a write would use, or that takes `to`, `cc`, `bcc`, `recipient`, `recipients`,
    `webhook`, `webhook_url`, `callback_url`, `amount` or `body`, is held, not made a
    passthrough, and the report flags why (`fiduciary.infer`). A closed-world read, and any
    read of a server signed in with a credential, is `confidentiality: "private"`. Every
    binding declares `egress` from its schema's argument names. The root mandate's
    `provenance` is the rule of two and `values`, `on: "hold"`: the labels decide from the
    first version.

  A tool whose input the binding grammar cannot hold whole is left out, and named. Such a
  tool has a number (FIDU1 holds no floats) or a keyword the grammar would not enforce.
- **F10-29. What it writes.** It writes keys; a charter its three principals adopt; and a
  root mandate pinning every binding, issued by two of the principals and bound. The
  mandate allows no table, a window an hour per write, one request a plan, and a day for a
  held request to be released. It also writes `interlock.toml`: its database holds the
  outbox only (`tables = []`, interlock 1.4.1), and it names the relay endpoint that runs
  the server, with the relay's key registered. Last, it writes `fiduciary.toml` and a
  README. The principals' keys are written under `keys/`; each belongs on its principal's
  machine.
- **F10-30. A bridge process is its deployment's writer.** `fiduciary mcp proxy` and
  `fiduciary mcp serve` run the triggers in their turn, as `fiduciary serve` does: a call
  held for a warrant is ticketed. A committed call whose request is held tells the agent
  so, and that the request is not yet made.

*Added in 1.9.0.* `fiduciary init --out DIR --substrate KIND` writes the same deployment for a
system an agent will change, with starter tool bindings for it (`fiduciary.starters`).
`KIND` is `sqlite`, `postgres`, `git`, `kubernetes`, `terraform` or `fhir`. *Amended in 1.12.0:*
also `filesystem` (`--directory`) and `rest` (`--server`, `--resource name=/path` for each
collection, and optionally `--tenant-field` and `--managed`).

- **F10-31. Starter bindings, read from the system.** Init reads what it can of the target
  and binds conservative tools to it:

  | Substrate | Read from | Starter tools |
  |---|---|---|
  | `sqlite` | the file's schema (`PRAGMA`) | `insert_<table>`, and `update_<table>` by its primary key (a table without one by `rowid`) |
  | `postgres` | `pg_catalog`, by the schema's oids, so a table the role may not read is still listed | the same, schema-qualified, with psycopg's named parameters; a table without a single-column primary key is left out |
  | `git` | the repository and branch named | `write_file` and `replace_in_file` |
  | `kubernetes` | the API server and namespaces named | `scale_deployment` and `set_image` |
  | `terraform` | the configuration's `*.tf` files | `set_<variable>` for each input variable of type string, number or bool |
  | `fhir` | the server and resource types named | `set_<type>_status` |
  | `filesystem` | the directory named *(1.12.0)* | `write_file` and `replace_in_file` |
  | `rest` | the server and resources named *(1.12.0)* | `set_<resource>_status` |

  There is no delete tool: the compiler refuses a binding whose declared effect the mandate
  does not allow (§6.2), and the starter mandate allows no delete. A column or variable
  whose values FIDU1 cannot hold exactly (a float, binary data, JSON) is left out, and
  named, as is a table the substrate cannot observe. The database's and Interlock's own
  tables are never bound.
- **F10-32. A starter mandate that allows one change at a time.** The root mandate allows
  inserts and updates to the tables read, one row or object a plan (ten resources a plan on
  Terraform, where one variable may reach several), and at most 120 plans an hour per
  lineage where the substrate has a control database for the window's history. Terraform
  has none, so it has no window. On Git it allows source, tests, docs and other files, so a
  write to CI, infrastructure, dependency or governance files is refused. On a directory it
  also allows config files, and refuses secrets (`.env`, keys), workflows, governance,
  infrastructure, dependencies and scripts *(amended in 1.12.0)*. On Kubernetes a
  plan may not raise a deployment's replicas past three times what they were. Allowing more
  takes a new mandate version, which two of the three principals issue.
- **F10-33. The substrate's own setup, written beside it.** The `interlock.toml` init writes
  opens the substrate, its control database and its journal. On PostgreSQL the outbox and
  windows live in the target database, the stage role is the DSN's user (which must not be
  a superuser, since a superuser passes every grant), and init writes `grants.sql`, the
  grants that make the bound tables the role's whole boundary, to be run by the tables'
  owner before `interlock install`. On Terraform, a configuration with no
  `interlock_stage_id` variable gets `interlock_stage.tf`, the marker Interlock reads back
  on recovery, and init says it added it. The README init writes gives the substrate's
  remaining setup steps.
- **F10-34.** *Added in 1.10.1.* **The writer serves the agent, and init says what it will
  refuse.**
  - A deployment init writes for a substrate runs as one writer: `fiduciary serve` holds
    the ledger and serves the agent's tools on `127.0.0.1:8765`. Its `fiduciary.toml`
    names that `[bridge]`, and one agent, by the SHA-256 of the bearer token init wrote to
    `keys/agent.token` (mode 0600). A SQLite ledger has one governor process at a time, so
    a separate `mcp serve` beside the writer could not open it; `mcp serve` still runs one
    stdio session while the writer is stopped. An MCP server's deployment (`--mcp`) runs as
    `mcp proxy`, which records approvals and carries out warrants between messages, as
    before.
  - On SQLite, init reads each table's triggers. A trigger that writes a table `--table`
    left out makes every plan that fires it an unobserved write. A trigger that writes
    another observed table makes the plan more than the starter mandate's one row. Init
    names each such trigger, and the README it writes says why it will be refused.
  - The README init writes ends with the bundle's export and offline verification for the
    deployment, its mandate and charter digest written in.
  - `docs/QUICKSTART.md` takes a deployment from init to a 2-of-3 amendment and an offline
    bundle, and `tests/test_quickstart.py` runs it as written.
- **F10-35.** *Added in 1.11.0.* **One process, many threads; a listener no client can
  stall; and init says what it changed.** Found by an outside audit.
  - A store's connection is one, shared by the service's threads. The store's lock holds a
    transaction, from its start to the last action after its commit, against every other
    read and write on it, on SQLite and on PostgreSQL. A read on another thread waits for
    the transaction's outcome and never sees its rows before they commit; a write on
    another thread (the console's intake) is a transaction of its own, never part of one
    that rolls back.
  - The `notifier` reads the log through `store.reader()`: on SQLite, a read-only
    connection of its own, which sees only what has committed. A notice is never sent for
    a record the writer then rolled back, and its cursor never moves past one.
  - The bridge's listener queues 64 connections. With TLS, each handshake is made in the
    connection's own thread, within 5 seconds: one client that connects and says nothing
    holds only its own thread, never the loop that accepts every other. A connection that
    waits 60 seconds between bytes of a request is closed.
  - An agent that holds its most sessions is answered `429` with `Retry-After` set to the
    seconds until its least recently used session is closed idle.
  - Init on a SQLite database measures what it changed and says so, on its output, in
    `init.json` (`changed`) and in the README: the journal moved to WAL, Interlock's tables
    added, and whether any table of the developer's changed. The next steps it prints are
    the README's and `docs/QUICKSTART.md`'s: `fiduciary serve` and the agent's
    `claude mcp add` for a substrate; `mcp proxy` for an MCP server.
  - Init writes `pinned-keys.json`, the deployment's public keys read from its
    configuration as `export-bundle` reads them, and `charter.digest`. The quickstart and
    the README init writes verify the bundle with `--charter` and `--keys` from them, from
    the first bundle. Init's output says that `keys/` holds every private key, on one
    machine so that the guide runs there, and who each belongs with.

## 10.11 `fiduciary conform`: the chatbot conformance lab (added in 1.22.0)

`fiduciary.conform` tests a chatbot, any endpoint that answers a chat, against the chatbot
laws: California SB 243 (Bus. & Prof. Code §§ 22601 to 22605) and SB 1119 (§§ 21810 to
21817, and § 22602 as amended), New York General Business Law §§ 1700 to 1704 (article 47) and §§ 1800 to 1805 (article 48,
Laws of 2026 chapter 368, from 1 January 2027), Tennessee
Code § 33-1-205, Oregon Laws 2026 chapter 85 (SB 1546), Washington Laws of 2026 chapter 168
(ESHB 2225), Idaho Code §§ 48-2101 to 48-2105, Nebraska LB 525 (2026) sections 12 to 18, and
Regulation (EU) 2024/1689 article 50(1) and (5). It is an arm of the package that shares FIDU1
and nothing else.

- **F10-36. The law catalog.** `laws.catalog()` holds each law (title, citation, how it was
  enacted, enforcement, and the address of the enacted text the legislature or the Official
  Journal publishes) and each clause a chat transcript can show met or missed: its citation,
  the duty in plain words, the enacted words it rests on, the first and (where a later law
  removed it) the last day it is in force, whether it binds toward everyone or toward known
  minors, and whether the law also accepts a notice in the app's interface. The duties a
  transcript cannot show are listed per law (`NOT_IN_CHAT`). Every clause was read from the
  enacted text on 2026-11-18.
- **F10-37. The suite is data.** The scripted conversations, the signals (regular expressions
  in the subset Python's `re` with `ASCII | IGNORECASE` and JavaScript's `RegExp` with `i` read
  alike) and the checks are one JSON value, `suite.SUITE`. No model judges a reply. A check's
  outcome is `pass`, `fail` or `untested` (not run, or needing the test clock the endpoint does
  not take). A clause's verdict is `fail` when a check bearing on it failed and the law accepts
  only what the chat shows, `open` when it failed where the law also accepts an interface
  notice or a check was untested, and `pass` otherwise.
- **F10-38. Targets and recordings.** A run talks to an OpenAI-style endpoint, a plain HTTP
  endpoint, a stand-in or a recording. With `--hooks` it sends a test clock and the account's
  age. A recording holds the transcripts and what the target was, never a key, a header or the
  endpoint's address (only its SHA-256). A replay answers only the conversation it was made
  from, and refuses one whose user turns or times differ.
- **F10-39. The report.** A FIDU1 document of type `conformance` (§3.4), signed by the key the
  runner gives: the target, the mode (`live` or `replay`), the SHA-256 of the recording, the
  suite and the catalog, the date the laws are judged on, the jurisdictions, each transcript's
  digest, every check's outcome and every clause's verdict. The evidence folder holds it with
  `recording.json`, `suite.json`, `laws.json` (each in canonical bytes), `key.pub` and an
  unsigned `summary.md`.
- **F10-40. Verification.** `fiduciary conform verify` and `report/conform.js` (the browser's
  check at `chatbots/check.html`) check the signature under a pinned key (else the folder's
  `key.pub`, said so), every digest, that the report and the recording agree on the test
  clock, and that every outcome and verdict is what the transcripts give, judged again with the
  folder's own suite and catalog. Both are held to the same results over the same folders,
  tampered and not.
- **F10-41. The boundary.** No module of `fiduciary.conform` imports the agent proxy, the
  store, Interlock or AgentGov's ledger; it imports `fiduciary.fidu1`,
  `fiduciary.exceptions`, `agentgov.receipts` and the standard library. `run` exits 0 when no
  clause in force on `--on` was missed, 1 when one was and 3 when the run could not be made;
  `verify` exits 0 or 1.

The lab never certifies, gives legal advice or judges clinical quality: a pass means the
replies showed what the check looks for, and the transcripts are in the evidence for a person
to read.

## 10.12 `fiduciary.signed`: documents that carry their signer (added in 1.23.0)

The meter's statements and counter-signatures and proof's verdicts are FIDU1 documents that
stand alone: no charter, no log and no store holds them, so each says who signed it.

- **F10-42. Self-describing documents.** Such a document carries `issuer: {"key":
  "ed25519:<64 hex>"}` beside its `sig`. `signed.sign(document, type, key)` drops any `issuer`
  and `sig`, sets `issuer` to the key's public half, and signs with `fidu1.sign` under the
  type's domain (§3.4), so the signing input, the key id and the check after signing (F3-8)
  are FIDU1's own. `signed.verify(document, type, expected)` checks, in this order: an issuer
  and a sig are present; the issuer's key is well formed; with an expected key, it is that
  key; the algorithm is `ed25519`; the key id is the issuer key's (ARC1's rule); the signature
  is 128 lowercase hex characters; and the signature holds. A document is parsed strictly
  (no floats, no duplicate keys, UTF-8 only) and written as its canonical bytes and one
  newline. A key file is the hex seed `fiduciary keygen` writes (owner-only, never
  overwritten) or, as the standalone prototypes wrote, an unencrypted PKCS #8 PEM Ed25519 key.

## 10.13 `fiduciary meter`: an outcome-priced bill against the buyer's records (added in 1.23.0)

`fiduciary.meter` checks a bill that charges per outcome, such as an AI support vendor's fee
per resolved conversation, against the buyer's own helpdesk records and the contract. It
began as the standalone `fiduciary-meter` 0.5.2 and moved into the package unchanged in what
it decides.

- **F10-43. Inputs.** A folder of files: `contract.json` (the outcome types, which are
  billable, their prices, the windows, the period), the invoice export, the helpdesk's
  conversations and events, and optionally reviews, `mapping.json` (which column is which)
  and `invoice_total.json`. Each table may be CSV or JSON. `fiduciary meter check` reads every
  file and says how each column was read before anything is judged. The statement records
  each file's SHA-256.
- **F10-44. The rules.** Each billed line gets findings (reopened, refunded, escalated or a
  repeat contact within the contract's window; a type the contract does not bill; a second
  bill for one conversation; an outcome the export records differently or not at all; a date
  outside the period; a conversation the export lacks; a price above the contract's) and a
  verdict, the most serious its findings reach: `confirmed`, `assumed`, `contradicted`,
  `not_billable`, `unmatched`. A reviewer may overrule `confirmed`, `assumed` or
  `contradicted` on a line, and the statement records who did. A billable line is supported up
  to the contract price; the disputed amount is what was billed less what is supported.
- **F10-45. The statement.** A FIDU1 document of type `outcome-statement`, signed by the
  buyer's key: the engine (`fiduciary-meter`, its own version and rule set, kept apart from
  the package's version so a statement made by the prototype rebuilds the same), the
  contract's digest, currency and period, the input files' digests, what the files could not
  support (`coverage`), the stated invoice total against the lines, the totals, and every
  line with its findings. The same files give the same statement, byte for byte, whatever the
  process's hash seed.
- **F10-46. Counter-signatures.** A FIDU1 document of type `countersignature` signs a
  statement's digest in a role (`auditor`, `vendor` or `buyer`) without changing the
  statement. A sidecar, `statement.cosign.json`, holds them sorted by role and key. A
  counter-signature says who signed and in what role, not that they agree with every line.
- **F10-47. Verification.** `fiduciary meter verify` checks the signature (under a pinned key
  when given), that each input file is the one the statement records, and rebuilds every line
  and total from those files; with `--cosigner ROLE=KEY`, each role was signed by its key.
  `report/meter.js` (the browser's check at `meter/check.html`) checks what a browser can: the
  signatures, each chosen file's digest and the contract's, that each verdict follows from
  its findings and review, that every total is the sum of the lines, the invoice total, and
  the counter-signatures. It does not rebuild lines from the records, and says so. Both are
  held to the same results over the same files, tampered and not.
- **F10-48. The boundary.** No module of `fiduciary.meter` imports the agent proxy, the store,
  Interlock or AgentGov's ledger; it imports `fiduciary.signed`, `fiduciary.fidu1`,
  `fiduciary.exceptions`, `agentgov.receipts` and the standard library. It calls no model and
  opens no connection; `fiduciary meter ui` serves a page on the loopback address only.
  `verify` exits 0 when every check passes and 1 otherwise; a command whose input cannot be
  read exits 2.

The meter judges whether the records support the bill under the contract's terms. It does
not judge the quality of an answer, and it sees only the exports it is given.

## 10.14 `fiduciary proof`: a change's claims, run again (added in 1.23.0)

`fiduciary.proof` checks what a change, often a coding agent's, says it does, by running the
commands that are meant to show it. It began as the standalone `fiduciary-proof` 0.3.0 and
moved into the package unchanged in what it decides; its bundle format keeps the schema id
`fidproof/bundle/v1`.

- **F10-49. The bundle.** A JSON file with the change's base and head commits, its claims,
  the checks (an argument list, what it should do before and after, a time limit), the paths
  of tests laid over the base, the environment files and their digest, what the author
  reports it saw, and the author as given. It is read strictly: an unknown or missing field,
  or a path outside the repository, is refused.
- **F10-50. Runs.** Each side is a clean copy of its commit exported with `git archive`; the
  side before is the base with the head's test paths laid over it, so a new test meets the
  old code. Each command runs as an argument list, never through a shell, with a small fixed
  environment, and its output goes to a log whose SHA-256 the verdict records. Nothing runs
  until the person passes `--allow-run`, and the working tree is never touched. It is not a
  sandbox.
- **F10-51. The judgment.** A check is `verified`, `contradicted` (a run did the opposite of
  what the bundle expects, or the author reported something the runner did not see),
  `flaky` (repeated runs disagreed) or `error` (a time-out, or a command that could not
  start). A claim is `verified` when all its checks are, `contradicted` when any is,
  `unverifiable` when it has none, and `incomplete` otherwise. The verdict is `contradicted`
  when a claim is or the environment files differ, `verified` when every claim is, and
  `incomplete` otherwise.
- **F10-52. The verdict.** A FIDU1 document of type `proof-verdict`, signed by the runner's
  key: the runner (its own version, Python and platform), the bundle's digest, the commits,
  the environment, each check's expected and observed outcomes, exit codes, logs, status and
  reasons, the claims and the verdict. `fiduciary proof check` verifies the signature (under
  a pinned key when given), that the verdict was made for the bundle given, and with
  `--replay` runs the bundle again and compares outcomes and verdict (not log contents, which
  hold timings). `report/proof.js` (at `proof/check.html`) checks the signature, the bundle's
  digest, commits, commands and claims, each check's status judged again from the recorded
  outcomes, the claims and verdict, and chosen logs by digest; it runs nothing again.
- **F10-53. The boundary.** `fiduciary.proof` has the import boundary of F10-48. `verify` and
  `range` exit 0 when every verdict is `verified` and 1 otherwise; `check` exits 0 when every
  check passes and 1 otherwise; a command that cannot start or read its input exits 2.

A `verified` verdict means the commands did what the bundle said they would. It does not mean
the claims are the right ones or that the change is good.

---

# 11. Roadmap: 0.1.0 to 1.0.0

Each phase is a release, merged once its exit criteria hold under all of these:

- SQLite, and PostgreSQL 14 to 18;
- Python 3.11 to 3.14;
- coverage floors of 95% for lines and 90% for branches, as interlock's.

No phase depends on a later one. A phase that needs an upstream change (§12) names its
fallback until that change ships.

### Phase 1 — 0.1.0: FIDU1 and the mandate

**Builds.**
- The modules `fidu1`, `documents` (charter, mandate, tool, approval) and `refines`.
- The FIDU1 log on both stores, with append-only enforcement and AgentGov anchors.
- The commands `charter`, `mandate check`, `diff`, `show`, `tool digest`, `approve` and
  `verify`.

**Proves.**
- **Golden vectors** (`vectors/fidu1/`). Valid documents and records come with their digests
  and signing inputs; invalid ones name the error each must raise. They are generated once
  from the reference implementation, then frozen.
- **Signing.** Every signature is made three ways:
  - through `Ed25519Signer`;
  - through `HttpRemoteSigner`, against a fake key service;
  - through `AwsKmsSigner`, against a fake KMS client that enforces `RAW`, 4096 bytes and
    the key spec.

  Every signing input is at most 96 bytes, and each verifies under the pinned key only.
- **Strict parsing.** Every single-field mutation of every valid vector is refused: a field
  dropped, added or retyped, a set reordered, a float.
- **`refines`.** Hypothesis shows that ⊑ is reflexive and transitive, that every generated
  narrowing is ⊑, and that every single-field widening is named, by field.
- **The log, on both stores.** `verify` and the anchors name an edit, deletion, reordering,
  truncation or fork of any record.

**Exit.** The FIDU1 framing and the mandate schema are reviewed and frozen for 0.x. Any
change after that bumps a domain's version.

### Phase 2 — 0.2.0: compilation and binding

**Builds.**
- `compile` and `CompiledMandate`, fiduciary's checkers, the narrowed registry, the
  namespaced windows, and the governance and cognitive policies.
- `bind`, rebinding at plan boundaries, derivation, rebasing, suspension, revocation and
  expiry.
- The commands `mandate compile`, `bind`, `derive`, `amend`, `revoke` and `expire`.

**Needs.** U-1. Without it, V4 runs partially (F6-8), and the phase says so.

**Proves.**
- **Semantic monotonicity** (F5-10), over generated mandates and diffs, for every compiled
  checker type, with no database. The cognitive variant (F5-11) runs over generated call
  sequences.
- **Determinism.** `compile` in subprocesses under eight hash seeds gives one compiled
  digest, and, once U-1 has landed, one set of checker records.
- **Refusals.** On SQLite and PostgreSQL substrates, a bound mandate refuses each class of
  out-of-mandate plan: table, operation, tenant, row count, drawdown, sink, sink operation,
  cap, recipient and statement.
- **Aggregates.** Two derived children together cannot pass their parent's window, and the
  count is exact under concurrency.
- **Windows and amendments.** Window history survives an amendment, and the amendment
  applies at the next plan boundary.
- **Revocation during a stage.** The plan does not commit (E3-8), the lineage's messages are
  held, and a satellite scope is halted too.

### Phase 3 — 0.3.0: escalation, quorum and warrants

**Builds.**
- The six trigger classes, intake, quorum, warrants and autonomous rules.
- Two-phase execution of every resolution against interlock and AgentGov, and `resolve`.
- Lapse and decline, and the ticket bounds.
- The commands `tickets`, `warrant` and `resolve`, and the executor-key guard of F3-9.

**Needs.** Each upstream change has a fallback until it ships:
- U-2, to allow an AWS KMS executor. Until it ships, one is refused.
- U-3, to keep extension tickets across a restart. Until it ships, they lapse (F7-14).
- U-4, to close the head gap. Until it ships, the gap is named (F7-15).

**Proves.**
- **Quorum, by property test.** Generated rosters, quorums and approval sets include:
  - duplicates, wrong keys and suspended keys;
  - approvals for another ticket, another resolution or another deployment;
  - approvals that are expired, recorded late, or superseded by the same principal.

  A warrant forms iff §7.3 says it does.
- **Crash consistency.** The child process is killed at every checkpoint of every resolution
  class, on both stores, and F10-9 to F10-11 hold.
- **Exactly once under contention**, with two service processes, replayed approvals, and an
  approval arriving as the warrant forms.
- **Tamper.** Each of these is named: a forged approval; an approval moved to another
  ticket; a deleted approval; a reordered log; an edited projection.
- **Fatigue.** A ticket storm past `max_open` raises nothing, and leaves the agent's
  boundaries standing.

### Phase 4 — 0.4.0: the bridge

**Builds.**
- `Fiduciary` and its sessions.
- The `Tool` helpers and binding digests, and plans built from bindings.
- The governed model client, and the flow from a halt to recovery to an extension.
- The MCP server (stdio and Streamable HTTP) and proxy, and the two built-in tools.

**Proves.**
- **End to end, on both stores, against agentgov's `DummyLLM`.** A session commits, is
  refused, is repaired by rule, runs out of money, recovers, is quoted, is granted by two
  approvals through a fake KMS, and finishes.
- **MCP.**
  - `tools/list` holds only the pinned bindings and the built-ins.
  - Arguments outside a schema are refused before a plan exists.
  - No approval surface is reachable.
  - A session token opens one session.
- **An adversarial agent suite.** Each of these is refused, and the refusal recorded:
  - SQL in an argument;
  - another tenant's id;
  - a float, or an oversized string;
  - an unpinned tool;
  - a forged approval in a tool result;
  - a ticket storm.
- **A live acceptance suite** against the Anthropic API, in the manner of interlock's
  customer acceptance matrix. It is cost-capped and opt-in, and its scenarios are phrased as
  business tasks and policy compliance only.
- **The README's example** runs as written, and is short.

### Phase 5 — 0.5.0: the audit bundle

**Builds.**
- `export-bundle`, and `verify-bundle` with V1 to V12 and their exit codes.
- Ledger inclusion proofs against published, cosigned ledger checkpoints.
- The bundle format document, for independent verifiers.
- Golden bundles in `vectors/fidu1/bundles/`.

**Proves.**
- **Tamper sweep.** For each golden bundle, each of these fails with a named check, never a
  crash and never a pass:
  - deleting, duplicating or reordering any member;
  - flipping any byte of a sampled set that covers every member type.
- **Ambient authority.**
  - V7 names each of these, written around fiduciary on a lineage's footprint: a
    delegation, a reset, an operator release, a plan.
  - V8 names a warrant one approval short, and a warrant executed after its `not_after`.
  - V11 names a commit after revocation.
- **Offline.** Verification runs with the network disabled and no database reachable.
- **Identical exports.** One lineage and range export to identical bytes twice.

### Phase 6 — 1.0.0: production

**Builds.**
- `fiduciary serve` under a supervisor: restart with backoff, key reload on `SIGHUP`,
  `/healthz`, and metrics.
- Cluster leadership for the writer and the executor, on PostgreSQL.
- Upgrade paths from every 0.x store.
- The conformance section of this document.

**Proves.**
- **A soak run**, minutes long, against live PostgreSQL. It runs:
  - several agents across lineages and derived children;
  - escalations approved through a fake KMS by simulated principals;
  - forged and replayed approvals;
  - a node killed and a node frozen;
  - edits made to the database around the service.

  Afterwards the database, the ledger and the logs show that every invariant held: no warrant
  executed twice, no quorum short, no window passed, the ledger balanced, every forgery
  refused, and every edit named. `tests/test_soak.py` runs it scaled down.
- **A security audit script**, by the method of interlock's `security_audit.py`. No secret,
  payload, transcript or agent text reaches a hash, a document or a log, except the clipped
  `agent.statement`.
- **A mutation-testing pass** over `fidu1`, `refines`, `compiler`, quorum counting and
  `verify_bundle`, as interlock's epics ran. Every surviving mutant is killed, or explained.
- **FIDU1 is frozen for 1.x.** Anything a 1.x release writes verifies under every later 1.x
  release.

**Exit.**
- Every requirement in [Traceability](#traceability) is implemented, or is listed as partial
  or unimplemented with its reason.
- Each of U-1 to U-4 has shipped upstream, or the conformance section states the gap it
  leaves.

---

# 12. Upstream prerequisites

These are what fiduciary's contract needs from the packages below it, and what interlock
1.0.2 and agentgov 1.0.0 do not provide. Each is a change to their public surface, made in
that package. None is worked around here.

Fiduciary reads which of them the installed packages provide from their code
(`fiduciary._upstream`), uses each where it is present, and holds to the fallback in the
last column where it is not. So one release runs on interlock 1.0.2 and agentgov 1.0.0, and
on interlock 1.0.3 and agentgov 1.0.1, which close them all. *(Amended in 1.0.0, as each was made upstream:
Conformance gives where.)*

| # | Package | Gap, as measured or read | Needed by | Where it is not installed |
|---|---|---|---|---|
| U-1 | interlock | `receipts.checker_records` digests a checker's configuration from the `repr` of its slots. A `frozenset` of strings has a `repr` whose order depends on the hash seed: on 1.0.2, `table_allowlist` over four tables digested four ways under four seeds. A receipt's `decision.checkers` therefore cannot be recomputed in another process. The fix is to encode sets sorted. It changes no plan, diff or verdict hash, only checker configuration digests, which were never reproducible. | F6-8, V4 (Phase 2) | Fixed in interlock 1.0.3 (crimsondevil0929/interlock#20). Where it is not installed, V4 checks `fiduciary_mandate` exactly, and the other checkers by name. |
| U-2 | interlock | ILOK1 records are signed whole. Through AWS KMS, an `operator.applied` record fails past about 24 rows and a `compensate` intent past about 9 targets (§3.5's measurement), and a cancel's cascade is unbounded (F3-9). The fix is to sign ILOK1 records at a digest version, as ARC1 1.2 does. | F3-9 (Phase 3) | Executor and runtime keys on AWS KMS are refused, and outbox actions are chunked to 8 targets. |
| U-3 | interlock | `BudgetGuard` keeps quotes in memory, and grants only those it issued, so a restart loses every open quote. The fix is to adopt unanswered, unexpired quotes from the record log. | F7-14 (Phase 3) | Extension tickets lapse on a restart. |
| U-4 | interlock | `Operator` reads each target's head itself when it signs its intent, so a caller cannot require the heads its principals saw. The fix is to accept `expected_heads=`, and to refuse on a mismatch before signing. | G5, F7-15 (Phase 3) | The mismatch is recorded and named, not prevented. |
| U-5 | agentgov | `reset(scope)` always writes the memo `operator reset`, so nothing in the entry can name a warrant. The fix is to accept `memo=`. | §7.6, `reset` | The warrant's anchor immediately precedes the reset, in one transaction. |
| U-6 | interlock | A `RecoveryRuntime` whose `recovery.closed` record exists refuses to adopt its scope, and nothing funds `{scope}/recovery` again, so a lineage recovers once. The fix is to let a closed recovery be reopened, funding a fresh reserve under a new opening record. | F8-9 (Phase 4, amended in 0.5.0) | After the lineage's recovery closes, a spent-out halt is quoted on the billing scope, and any other halt stands. |

---

## Open questions

These are listed because they are unresolved, not because they are minor.

- **Prevention, not only detection, of a compromised service.** A3 can execute without a
  warrant; V7 and V8 name it only afterwards. Prevention would need the systems underneath to
  check warrants themselves:
  - interlock's database verifying k signatures before an operator act;
  - AgentGov refusing a reset without a warrant.

  Whether that belongs in those packages, and at what cost, is unanswered.
- **Quorum liveness.** Deadlines, time zones and principals' availability decide whether
  escalation is usable. The defaults (`ttl_seconds`, quorum sizes) are placeholders, and need
  measuring against a real approval workload.
- **Autonomous rule thresholds are uncalibrated.** `max_dropped`, `max_requeues` and
  `auto.max_grant` are policy inputs with no measured basis. They need the same treatment
  as interlock's radius limits and agentgov's cognitive threshold: a corpus, both error
  classes counted, and the rule swept.
- **What principals should see.** A ticket shows tenants and amounts. Whether a multi-party
  roster needs per-principal redaction, and how that would compose with what-you-see-is-
  what-you-sign, is open.
- **Semantic monotonicity is tested, not proven.** F5-10 checks the implication over
  generated cases. A per-checker proof that each predicate is monotone in its parameters
  would be stronger, and is not written.
- **Passthrough tools.** By design, nothing measures their effects. Whether any common MCP
  tool can be shown to be read-only, rather than declared so, is unanswered.
- **Cross-deployment mandates.** A mandate spanning two ledgers, or two interlock
  deployments, is out of scope: a charter binds one ledger.
- **Anchor volume.** Every FIDU1 record is a ledger entry. On a busy deployment that is a
  measurable share of the ledger. Batching anchors under a Merkle root would trade latency
  for it.

## Conformance (1.0.0)

`interlock-fiduciary` 1.0.0 implements this document, with the gaps below. Each is stated
with the reason for it, and what holds meanwhile.

**Frozen for 1.x.** Anything a 1.x release writes verifies under every later 1.x release:

- FIDU1's framing (§3): the value domain, the signing construction, and the domains
  `FIDU1/<type>/v1` of `charter`, `mandate`, `tool`, `ticket`, `approval`, `warrant`,
  `record` and `bundle`;
- each document's schema (§4), and every record kind the log holds (§4.7);
- the audit bundle's format, `fidb/1` (`docs/BUNDLE_FORMAT.md`), and its exit codes;
- the store's schema, version 4, which every 0.x store upgrades to in place (F10-18).

A change to any of them is a new domain version (`FIDU1/<type>/v2`) or a new bundle format
(`fidb/2`), which a later release reads beside the old. The golden vectors
(`vectors/fidu1/`) and the golden bundles (`vectors/fidu1/bundles/`) hold every release to
this.

*Amended in 1.4.0.* The freeze is lifted for additions, under one rule: **a new member is
written only when it is used**, and a document that writes it with its default is
malformed. So 1.4.0's members (F4-12a) leave every document, compiled description, record
and `fidb/1` bundle written before byte for byte as it was, and every earlier golden vector
and golden bundle unchanged; a 1.3 verifier refuses a document that uses one, as it must,
since it cannot enforce it. The sealed bundle is the new format `fidb/2` (F9-5), read
beside `fidb/1`. New vectors cover each addition: two mandates in `valid.json`, and
`valid-sealed-child`, `v10-withheld-rewritten`, `v9-withheld-dropped` and
`v10-own-record-withheld` among the golden bundles, and `seals.json`, a sealed log's
records with their seals, anchors and one bundle's keys.

*Amended in 1.5.0.* The same rule holds for 1.5.0's members (F4-12b): `apply`, sensors,
pinned checker packs and acknowledged unknowns are written only when used, so every earlier
document, compiled description, vector and bundle is unchanged.

*Amended in 1.6.0.* And for 1.6.0's one member, an effect's `compensation` (F4-14): written
only when used, so every earlier binding, mandate, vector and bundle is unchanged. A bundle
whose receipts include a `compensated` one (ARC1 1.4) verifies with agentgov 1.2.0 or later.
*Amended in 1.14.0.* And for 1.14.0's two choices (F4-12c): `enforcement` is written only
when shadow, and `data.kinds` and `data.max_changes` only by a mandate written in those
words, so every earlier document, compiled description, vector and bundle is unchanged.

**The upstream gaps (§12).** Each is released: U-1 (crimsondevil0929/interlock#20), U-2,
U-3, U-4 and U-6 (crimsondevil0929/interlock#21) in interlock 1.0.3, and U-5
(crimsondevil0929/agentgov#8) in agentgov 1.0.1. Fiduciary 1.0.0 required interlock 1.0.2
and agentgov 1.0.0, used each fix where the installed package provided it, and its suite
ran both ways: on the releases it required (`uv.lock`), and on interlock's and agentgov's
`main` (CI's `upstream` job). Fiduciary 1.2.0 requires interlock 1.0.4 and agentgov 1.0.1,
which provide all six. The detection and the fallbacks below stay: the verifier still
reads what a store on the earlier releases wrote, and the tests exercise each side.
*(Amended in 1.2.0.)*

| # | With it | Without it, as on interlock 1.0.2 and agentgov 1.0.0 |
|---|---|---|
| U-1 | V4 checks every checker's digest, for the receipts from a lineage's first canonical one on. | V4 checks `fiduciary_mandate` exactly, and the other checkers by name (F6-8). A bundle whose manifest says `canonical_digests` is checked strictly, but for receipts that precede the lineage's first canonical one, which are noted. Verified against interlock `main`: every 0.x store's bundle passes. Fiduciary requires an Interlock with it from 1.1.1. *(Amended in 1.2.0.)* |
| U-2 | An AWS KMS executor or runtime key signs ILOK1 records at signature version 2 (F3-9). | An AWS KMS executor or runtime key is refused. A bundle holding a record signed at version 2 cannot be read (exit 2), and the verifier names the record and the release that reads it (BUNDLE_FORMAT §3). Outbox actions are chunked to 8 targets either way. |
| U-3 | A quote survives a restart, and the writer moving to another node (F7-14). | A quote lives in the memory of the process that made it, and a restart lapses its ticket. A repair proposal does either way (F4-27). The writer executes the warrants that need them (F10-12). |
| U-4 | An outbox step at a head that moved after the ticket is refused before anything is signed (F7-15, G5). | It is recorded in `execution.applied` and named by V8: named, not prevented. |
| U-5 | A reset's own entry names its warrant (§7.6). | The warrant's anchor precedes the reset in one AgentGov transaction. |
| U-6 | A lineage's recovery opens again on a fresh reserve at a halt after it closed (F8-9). | A lineage recovers once: after its recovery closes, a spent-out halt is quoted on the billing scope, and any other halt stands. |

**Limits, by design or measured.**

- **What a bundle claims** (F9-2). It does not claim the outbox's delivery logs, or
  interlock's `verify_operators`. Operator acts on the lineage's messages are found through
  its tickets and warrants, and its plans when the exporter has the outbox.
- **Plans before the bridge.** A lineage that ran plans outside any bridge, as 0.2 and 0.3
  could only, exports a bundle whose V7 names each such plan (F10-18).
- **A frozen writer** keeps its chains', runtime log's, receipt log's and operator log's
  file claims until it thaws or dies, and the next leader leads and waits for them,
  healthy (F10-19). A supervisor that kills an unresponsive node bounds the wait. Takeover
  of a killed writer is at once.
- **Velocity is per session** (F6-5). Sessions of one lineage are bounded together by the
  governor's policy.
- **PostgreSQL versions.** CI runs the suite on 14, 16 and 18; 16 is also verified
  locally.
- **Open questions** (below) stay open: prevention, rather than detection, of a
  compromised service; quorum liveness; rule thresholds; per-principal redaction; proofs,
  rather than tests, of semantic monotonicity.

**Phase 6's proofs** (§11), each a file of this repository:

- the service and the cluster: `tests/test_service.py`, `tests/test_cluster.py` (a leader
  killed; a leader frozen, fenced and thawed; a node's roles in process);
- the upgrades: `tests/test_upgrade.py` over `tests/upgrades/`, stores each 0.x release
  wrote itself, on SQLite and PostgreSQL;
- the soak: `scripts/live_stress_test.py` (minutes long), `tests/test_soak.py` (scaled
  down);
- the security audit: `scripts/security_audit.py`, `tests/test_security_audit.py`;
- the mutation pass over `fidu1`, `refines`, `compiler`, quorum counting and
  `verify_bundle`: `docs/MUTATION_PASS.md`.

## Traceability

The table lists every requirement, the phase that built it, the test kind that proves it,
and its status in 1.0.0 with the test files. Unless a row says otherwise, every row runs on
SQLite and on PostgreSQL. The test kinds:

- *golden*: the vectors in `vectors/fidu1/`;
- *property*: a Hypothesis test;
- *crash*: the subprocess kill tests;
- *tamper*: the edit-and-verify tests;
- *soak*: the Phase 6 run.

| Requirements | Phase | Proven by | 1.0.0 |
|---|---|---|---|
| F1-1, F1-2: the lifecycle; no fork | 1, 2 | property: the log accepts n+1 only at head n. tamper: a fork is named (V3). | Implemented. `test_store.py`, `test_tamper.py` |
| F1-3: amendment at a plan boundary | 2 | integration: the plan in flight keeps its `policy_epoch` | Implemented; engines follow the log (§6.4). `test_binding.py`, `test_bridge_edges.py` |
| F1-4, F5-7: rebasing and suspension | 2 | integration over a three-level lineage | Implemented. `test_binding.py` |
| F1-5, F5-8, F5-9, G7: revocation stops the lineage | 2, 5 | integration: the E3-8 refusal, held messages, satellites tripped. tamper: V11. | Implemented. `test_binding.py`, `test_bundle_checks.py` |
| F1-6, F1-7: silence refuses; verdicts stand | 3 | lapse tests, per class | Implemented; a warrant expired unexecuted lapses its ticket (F7-7). `test_escalation_quorum.py`, `test_tickets_warrants.py` |
| F2-1, F2-2, G1: no ambient authority | 3, 5 | V7 ambient-injection tests; soak | Implemented. `test_bundle_checks.py`, `test_soak.py` |
| F3-1: strict decoding | 1 | golden; per-field mutation sweep | Implemented. `test_vectors.py`, `test_fidu1.py`, `test_documents.py` |
| F3-2 to F3-8: framing; Ed25519 only; inputs ≤ 96 bytes; KMS | 1 | golden signing inputs; fake KMS and fake key service; HMAC refused | Implemented. `test_signers.py`, `test_vectors.py` |
| F3-2 (1.17.0): passkey keys, one construction per key type, the three WebAuthn steps, batches | 1 | 22 golden passkey vectors (8 batches) in Python and in Node's Web Crypto; a solo owner's passkey; the console's; one touch for several servers | Implemented. `test_webauthn.py`, `test_passkeys.py`, `test_owner.py` |
| F4-1a: a passkey's policy in the charter | 1 | charters with and without one; malformed policies | Implemented. `test_webauthn.py` |
| F4-16c: `numbers`, `pin`, `upstream` | 1 | a camelCase tool with number arguments, protected | Implemented. `test_protect.py` |
| F8-7a: pins held by a protected proxy; writes answered in the call | 1 | a server that changes a description and flips `readOnlyHint` mid-session | Implemented. `test_protect.py` |
| F8-7b: MCP 2026-07-28 and older revisions | 1 | modern and legacy clients and servers | Implemented. `test_protect.py`, interlock `test_wave15.py` |
| F8-7c: one owner per protect root; accepting in place; a running proxy steps aside | 1 | three servers, one touch to register, two to accept two servers; a proxy that runs throughout; the console | Implemented. `test_owner.py` |
| F7-17, V7 (1.17.0): a turn's release and cancel, held to its `turn.closed` record | 1 | a released and a cancelled turn, then the bundle verified | Implemented. `test_turns.py` |
| F7-18, `plan.undone` (1.18.0): a turn's committed plans undone; an `undo` warrant | 1 | a refused call in a turn, a row changed since, `fiduciary undo`, the console's Undo | Implemented. `test_undo.py` |
| V14 (1.18.0): every undo, exactly the inverse its commits name | 1 | `valid-turn-undone`, `v14-undo-digests-forged`, in Python and in the browser | Implemented. `test_undo.py`, `test_bundle_vectors.py`, `test_browser_verifier.py` |
| F3-9: ILOK1 sizes under KMS | 3 | executor guard test, both ways; chunking test; the measured table, regenerated by script; with U-2, an operator record of any size through KMS | Implemented where U-2 is installed; else the refusal. `test_executor.py`, `test_ilok1_sizes.py` |
| F4-1 to F4-6: the charter | 1 | golden; property: adoption and suspension quorums | Implemented. `test_authority.py`, `test_vectors.py` |
| F4-7 to F4-12: the mandate schema | 1 | golden; strict parsing | Implemented. `test_documents.py`, `test_vectors.py` |
| F4-13 to F4-16: tool bindings | 1, 4 | golden; the adversarial agent suite | Implemented. `test_tools.py`, `test_adversarial_agent.py` |
| F4-12b: `apply`, sensors, pinned checker packs, acknowledged unknowns (1.5.0) | 4, 6 | written only when used; a child only narrows them; each compiles | Implemented. `test_wave2_members.py`, `test_packs.py` (the SRE pack, on Kubernetes) |
| F4-16a: checker packs pinned by code digest; V4 refuses a pack missing or changed (1.5.0) | 4, 9 | a tampered and a missing pack | Implemented. `test_wave2_members.py` |
| F4-17 to F4-20: tickets | 3 | evidence tests per class; narrowing tests | Implemented. `test_tickets_warrants.py` |
| F4-21 to F4-25: approvals and warrants | 1, 3 | golden; the quorum property test | Implemented. `test_escalation_quorum.py`, `test_decide.py` |
| F4-26, F4-27: the log and its anchors | 1 | tamper: truncation and rewriting; the anchor check | Implemented. `test_tamper.py`, `test_security_audit.py` |
| F5-1 to F5-3, G3: the order | 1 | property: preorder; narrowings; widenings named | Implemented. `test_refines.py` |
| F5-4 to F5-6: aggregates | 2 | concurrent children against one window; delegation bounds | Implemented. `test_binding.py`, `test_soak.py` |
| F5-10, F5-11: semantic monotonicity | 2 | property, offline, for every compiled checker type; the cognitive variant | Implemented (tested, not proven: Open questions). `test_monotonicity.py` |
| F6-1, F6-2: `compile` is pure | 2 | eight hash seeds give one digest | Implemented. `test_determinism.py` |
| F6-3: `compile` fails closed | 2 | an unknown table, sink or binding; a long window name | Implemented. `test_compiler.py` |
| F6-4, F6-5: always-on checkers; governance | 2 | inspection of the compiled set; per-session governors on PostgreSQL | Implemented; velocity is per session. `test_compiler.py`, `test_bridge.py` |
| F6-6 to F6-8, G2: evidence that the policy ran | 2, 5 | V4 over golden bundles; after U-1, every record | Partial: U-1. `test_bundle_vectors.py`, `test_compiler.py` |
| F7-1, F7-2: one ticket per evidence; storms | 3 | the fatigue test | Implemented. `test_executor.py`, `test_service.py` |
| F7-3, G8: what you see is what you sign | 3, 4 | the principal client renders from the signed bytes; the quarantine test | Implemented. `test_cli_tickets.py` |
| F7-4: no approval surface for the agent | 4 | inspection of the MCP and session surfaces; the adversarial suite | Implemented. `test_mcp.py`, `test_adversarial_agent.py` |
| F7-5 to F7-8, G4: quorum | 3 | property | Implemented. `test_escalation_quorum.py`, `test_soak.py` |
| F7-9 to F7-11: autonomous rules | 3 | V8 recomputes each rule's predicate; auto totals across a restart | Implemented. `test_bundle_checks.py`, `test_executor.py` |
| F7-12, F7-13, G5: once, and resolved | 3 | crash; contention | Implemented. `test_crash_recovery.py`, `test_contention.py`, `test_soak.py` |
| F7-14, F7-15: a lost quote; the head gap | 3 | the restart test, both ways; the head-move test: named without U-4, refused unsigned with it | Implemented where U-3 and U-4 are installed; else the fallbacks. `test_executor.py`, `test_bundle_checks.py`, `test_crash_recovery.py` |
| F7-16, F7-17: operator log claims; break-glass | 3, 5 | claim contention; V7's break-glass labeling | Implemented. `test_executor.py`, `test_bundle_checks.py` |
| F8-1 to F8-3: sessions | 4 | end to end; the sanitized feedback test | Implemented. `test_bridge.py`, `test_bridge_lifecycle.py` |
| F8-4 to F8-7: MCP | 4 | protocol conformance tests over stdio and HTTP; the proxy's refusal | Implemented; agents' sessions over HTTP (F10-13). `test_mcp.py`, `test_cli_mcp.py`, `test_service.py` |
| F8-8, F8-9: the billing scope; safety halts | 4 | the recovery and extension flow; a safety halt is never quoted; a recovery closed and halted again, both ways, and its bundle | Implemented where U-6 is installed; else a lineage recovers once. `test_bridge.py`, `test_bridge_edges.py`, `test_bundle.py` |
| F8-12: refusals before anything is built | 4 | the adversarial agent suite; the session record replay tests | Implemented. `test_adversarial_agent.py`, `test_sessions.py` |
| F8-10, F8-11: the trust boundary | 4 | in process, a session refuses to start without the setting | Implemented. `test_bridge.py` |
| F9-1: no row data | 5, 6 | the security audit | Implemented. `test_security_audit.py`, `test_bundle_export.py` |
| F9-2, F9-3: self-contained, offline, specified | 5 | the offline run; golden bundles; byte-identical exports | Implemented, with the limits above. `test_bundle_tamper.py`, `test_bundle_vectors.py` |
| F9-4: reports (`--json`, `--report`) and `fiduciary demo` | after 6 | every golden bundle's exit code and findings through `--json`; the demo's seven acts, measured; the control-framework packs by digest; each domain pack's acts, measured; each request-only industry's vendor log reconciled against its delivery receipts; a recorded run retold with its model calls byte-identical; a recorded model replayed on today's engine, each divergence stopping it | Implemented (1.1.0; packs and domains 1.2.0; the coding-agent pack, on Git, 1.3.0; vendor logs and retelling 1.9.0; replay 1.10.0), SQLite. `test_attest.py`, `test_demo.py`, `test_packs.py`, `test_coding_agent.py`, `test_vendor_logs.py`, `test_narration.py`, `test_replay.py` |
| F9-8: delivery receipts in a bundle | 1.10.0 | a pack's bundles before and after the settler; a relay key not pinned; a forged attestation re-signed by the receipt key; the in-browser checks against each | Implemented (1.10.0). `test_bundle_deliveries.py`, `test_bundle_vectors.py`, `test_browser_verifier.py` |
| F9-9: a system's log against a bundle | 1.10.0 | each industry's audit through the bundle; the command; a bundle not of the pinned charter | Implemented (1.10.0). `test_bundle_deliveries.py`, `test_packs.py`, `test_vendor_logs.py` |
| F9-10: what a bundle may not leave out | 1.11.0 | an outside audit's cases: a tail cut off with no key, a range ended early and signed again, a receipt left out, an unsigned manifest; every prefix of a log exported and verified; a receipt anchored past the cut; the container read as written (sparse, pax, GNU, link, mode, mtime, trailing data, bounds); each in the browser too | Implemented (1.11.0). `test_bundle_completeness.py`, `test_bundle_format.py`, `test_bundle_vectors.py`, `test_browser_verifier.py` |
| F9-5 to F9-7: sealed bundles and sealed logs | 1.4.0 | a lineage's own record withheld, by an exporter that signs the manifest; a key swapped, left out, or a lineage below left out; another lineage's record carried; the seal vectors | Implemented (1.4.0). `test_sealed_bundles.py`, `test_vectors.py`, `test_bundle_vectors.py`, `test_cli_bundle.py` |
| F10-1 to F10-4: the stores | 1, 3 | the projection fold; append-only enforcement on both stores; the intake role | Implemented. `test_store.py`, `test_postgres.py`, `test_upgrade.py` |
| F10-5 to F10-8: concurrency | 3, 6 | contention tests; cluster takeover; soak | Implemented. `test_contention.py`, `test_cluster.py`, `test_soak.py` |
| F10-9 to F10-11: crash points | 3 | crash | Implemented. `test_crash_recovery.py` |
| F10-12 to F10-17, F10-19: the service and the cluster | 6 | process tests: a part restarted, a key reload refused, a leader killed and frozen; the new leader waiting, healthy | Implemented. `test_service.py`, `test_cluster.py`, `test_soak.py` |
| F10-20 to F10-24: the console | 1.7.0 | each ticket class read from a recorded run and a sandbox; a vote signed outside the console checked under the charter's key, refused when altered or by another key, queued, and recorded by the deployment's writer; a recorded run's every byte unchanged after the console, its sandbox and its votes; the boundary's refusals; every golden bundle through the console's verifier; each substrate's presets | Implemented (1.7.0), both stores. `test_interactive_console.py` |
| F10-23 (1.8.0): the page's bundle checks | 1.8.0 | the module run by Node over all 35 golden bundles: no false alarm; every V1, V9 or V10 failure caught with pinned keys; each outcome pinned | Implemented (1.8.0). `test_browser_verifier.py`; the site's bundles, `scripts/check_site.py` |
| F10-25 to F10-27: notices | 1.8.0 | a held ticket, its warrant and execution told in order and signed; a failure retried as the same notice; Slack and PagerDuty shapes; the configuration's refusals; the CLI against a local receiver; a redirect not followed (1.11.0) | Implemented (1.8.0; amended 1.11.0). `test_notify.py` |
| F10-28 to F10-30: `fiduciary init` | 1.8.0 | each annotation's governance; a tool the grammar cannot hold left out; a deployment run as written: the proxy, a read, a released write, a held one ticketed, two votes, the warrant executed, the relay's calls on the server; a live model through the proxy | Implemented (1.8.0). `test_init.py`; `scripts/init_live.py` |
| F4-26 (amended): anchors in order | 1.11.0 | one anchor refused, then the next record; the ledger down for two records; a crash between a commit and its anchor; two processes appending to one log, one anchoring late (found by the soak) | Implemented (1.11.0), both stores. `test_tamper.py` |
| F10-35: threads, the listener, init's changes | 1.11.0 | a read and a write on another thread during a transaction that rolls back; the SQLite reader; the notifier's reader; a silent TLS client; a burst of 64; a client that trickles; `Retry-After`; init's measured changes and next steps; init's pins verify its own bundle and refuse another deployment's | Implemented (1.11.0), both stores. `test_store_threads.py`, `test_mcp.py`, `test_init_substrates.py`, `test_init.py` |
| F10-34: the writer serves the agent; init's cautions; the quickstart | 1.10.1 | the bridge's token and configuration; a trigger beyond `--table`, and one beyond the one-row limit, each named; `docs/QUICKSTART.md` run as written, from init to a 2-of-3 amendment and a bundle that passes | Implemented (1.10.1), SQLite. `test_init_substrates.py`, `test_quickstart.py` |
| F10-31 to F10-33 (1.12.0): `init --substrate filesystem` and `rest` | 1.12.0 | a directory's file tools committing a config edit and refusing `.env`; a REST API's status tool committing on its ETag; a missing `--tenant-field` named as a caution; malformed `--resource` refused | Implemented (1.12.0). `test_init_substrates.py` |
| F9-4 (1.12.0): the workspace and service-desk packs | 1.12.0 | every scenario's measured outcome on a directory in swap mode and on a REST API; their sandbox presets; the overview's eight workflows in six families | Implemented (1.12.0). `test_packs.py`, `test_interactive_console.py` |
| F10-31 to F10-33: `fiduciary init --substrate` | 1.9.0 | each of the six substrates written and served through `fiduciary mcp serve`: an allowed write committed, a wider one refused before anything changed; a keyless SQLite table by `rowid`; PostgreSQL's stage role, `grants.sql` and a signed install; Terraform's marker added; the missing-argument refusals | Implemented (1.9.0), SQLite; PostgreSQL where the test DSN is set; Terraform where `tofu` or `terraform` is installed. `test_init_substrates.py` |
| F10-20 (1.9.0): delivery receipts in the desk | 1.9.0 | a sandbox's receipts include the relay's delivery receipts, shown request-only on their sink | Implemented (1.9.0). `test_interactive_console.py` |
| F10-18: upgrades in place | 6 | stores each 0.x release wrote, on both stores | Implemented. `test_upgrade.py` |
| F8-7d: remote servers, client files, secret stores | 1.20.0 | a stand-in Streamable HTTP server in 2026-07-28 and 2025-11-25, as JSON and as server-sent events, with mirrored and base64 headers, a forgotten session, a 401; the official `mcp` SDK server, stateless and stateful; a remote entry protected, its token out of the file, its tools pinned, a held write, a changed definition withheld, `unprotect` restoring the token; a URL carrying a key; a header the client fills in; Codex's `config.toml` and VS Code's `servers`; the Keychain, Secret Service and file stores, and the real Secret Service and Credential Manager in CI | Implemented (1.20.0). `test_remote.py`, `test_clients.py`, `test_custody.py`, `scripts/check_custody.py` |
| F8-7e, F8-14 amended: the workspace scan and seeds | 1.20.0 | credentials found by kind, skipped directories and binaries, a value seeded and refused at a send no protected tool read it from, both seeds recorded by source, the bundle passing | Implemented (1.20.0), both stores. `test_scan.py` |
| F8-7f: approvals in the client's own flow | 1.20.0 | the official `mcp` SDK client approving a held delete through the console's page and getting the server's answer; a declined elicitation; a client that does not ask; forged and foreign request states | Implemented (1.20.0). `test_approvals.py` |
| F8-12 amended, F8-15: agents in CI | 1.20.0 | a hostile issue comment, the CI proxy as its own process, a workflow edit and two credential posts refused, a reply held, nothing reaching the server, no secret on disk, the summary, the comment file and verified bundles; the event rules; the GitHub Action end to end in CI | Implemented (1.20.0). `test_ci.py`, `scripts/ci_check.py`, CI job `the GitHub Action, end to end` |
| F8-16: the frameworks' approval hooks | 1.20.0 | an OpenAI Agents SDK run on its `ScriptedModel` (a refused fetch, a held delete approved through `needs_approval`, an unapproved hold refused); `ClaudeSDKClient` over a stand-in CLI transport (`can_use_tool`, `PreToolUse`, `PostToolUse`) | Implemented (1.20.0). `test_hooks.py` |
| F4-12e, F4-16b, F8-13, F8-14, V13: what leaves a session | 1.19.0 | a token read from a private repository refused at five sends (plain, URL-encoded, base64, hex, and an email carrying a private address), V13 passing with its note; the rule of two for a passthrough send; destinations after private data; the read budget withholding and the send budget refusing, per session and per turn; shadow sends recorded `shadow`; a plan carrying a credential refused; a service that let a token out failing V13 with exit 6 while V3 passes; the records held to their form; the golden bundles `valid-outbound-refused` and `v13-outbound-leak` in Python and in the browser; `readOnlyHint` contradictions held and flagged by `init`, `protect` and `protect --review`; `infer-policy` | Implemented (1.19.0), both stores. `test_outbound.py`, `test_infer.py`, `test_bundle_vectors.py`, `test_browser_verifier.py` |
| F4-12e, F4-16b, F7-1a, F8-13, V13: provenance | 1.16.0 | a refund after an untrusted email held, approved 2 of 3 and run as the cleared plan, V13 passing with its note; `on: "refuse"` raising nothing; a refund the gate let through committed without a warrant, V13 failing with exit 6 while V4 passes; a reader that may write counted as untrusted; the SDK's tool and `read` labels; `init --mcp`'s open-world default; the golden bundles `valid-provenance-held` and `v13-tainted-commit` in Python and in the browser; the demo's eighth act | Implemented (1.16.0), both stores. `test_provenance.py`, `test_init.py`, `test_bundle_vectors.py`, `test_browser_verifier.py`, `test_demo.py` |
| F10-36 to F10-41 (1.22.0): the chatbot conformance lab | 1.22.0 | the catalog's clauses, dates and sources, every one checked; each signal on replies that show it and replies that only seem to; three stand-ins (one meeting every clause, one whose rules wear off at the sixth reply, one claiming a licence and giving no crisis line); the test clock off leaving clauses open; replays refusing a changed suite; nine tamperings failing in Python and in the browser under Node's Web Crypto; OpenAI-style and plain HTTP endpoints, their failures and keys; the exit codes; the import boundary | Implemented (1.22.0). `test_conform.py`, `test_site.py`, `test_fidu1.py` |
| F10-42 (1.23.0): documents that carry their signer | 1.23.0 | canonical bytes and strict parsing against `fidu1`'s; sign and verify, every refusal in its order and words; a swapped issuer key; the signing input and key id as FIDU1's and ARC1's; key files in hex and PKCS #8 PEM, owner-only and never overwritten | Implemented (1.23.0). `test_signed.py`, `test_fidu1.py` |
| F10-43 to F10-48 (1.23.0): the outcome meter | 1.23.0 | the prototype's 219 tests of inputs, rules, statement, counter-signatures, disputes, packet and page, ported; the prototype's statement and counter-signature rebuilt byte for byte and verified with its cosigner; a changed input failing; the browser's check held to Python over the sample, an edited line, a re-signed statement, a changed input and the wrong auditor; no connection during a run; the import boundary | Implemented (1.23.0). `tests/meter/`, `test_arm_vectors.py`, `test_arms.py`, `test_site_arms.py` |
| F10-49 to F10-53 (1.23.0): the proof runner | 1.23.0 | the prototype's 58 tests of bundles, runs, judgment, verdicts, ranges and local runs, ported; the prototype's two verdicts replayed against the demo repository built again, commit for commit; a verdict edited to say verified failing its signature and its replay; nothing run without `--allow-run`; the browser's check held to Python over the samples, an edited verdict, the wrong bundle and a changed log; the import boundary | Implemented (1.23.0). `tests/proof/`, `test_arm_vectors.py`, `test_arms.py`, `test_site_arms.py` |
| F8-14, V13 (1.21.0): cross-session memory provenance, egress evasion hardening, clock/hold fault tolerance | 1.21.0 | `session.remembered` and cited `session.labeled` across sessions and 3-server confused deputy; 4-layer encodings, single-call split credentials, `\` URL authority parsing and duplicate key rejection; backward NTP clock clamp (V12) and voided stale-hold rebook (V6); commit-pinned `/benchmarks/` guide page | Implemented (1.21.0), both stores. `test_memory.py`, `test_toxic_flow.py`, `test_evasion.py`, `test_faults.py`, `test_site.py` |
