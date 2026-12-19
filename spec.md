# Attribution Receipts — MVP Schema Spec (v1)

Episode 1 of 3 (card C-0374). Spec only: schema + fixtures + validator. Episode 2
(C-0375) implements the offline stdlib emitter/verifier against this spec.

## Purpose

An **attribution receipt** is a small, tamper-evident JSON document that pairs an
agent outcome with the evidence and authority that produced it, so an MSP and a
customer can settle an outcome-billing clause without trusting either party's
system alone. Receipts are distributed bundled inside ticket-system connectors,
or free on buyer request as dispute evidence. Zero vendor lock-in: the format is
plain UTF-8 JSON, verification is Python-stdlib-only (no crypto platform, no
cloud service), and every hash is SHA-256.

The design follows the convergent conventions surveyed in K-0303: JCS canonical
bytes before hashing, SHA-256 hash chains, Merkle root per batch, three-valued
verdicts (MATCH / DRIFT / UNVERIFIABLE), and an out-of-band pinned trust anchor.

## Document shape

One receipt = one JSON object (UTF-8), conforming to `schema.json`. A batch is a
`batch` object shared by receipts emitted together (same Merkle root). A bundle
file (episode 2+) is an array of receipts plus batch metadata; the per-receipt
document below is the atomic unit and is what the schema governs.

### Field groups

1. **Envelope**
   - `receipt_format`: const `"heartwood-attribution-receipt"` — lets external
     tools recognize the format and refuse unknown ones.
   - `receipt_version`: integer ≥ 1. Breaking changes bump this; additive
     changes keep it.
   - `receipt_id`: `rec_` + 16–64 lowercase hex chars.
   - `created_at`: UTC timestamp `YYYY-MM-DDTHH:MM:SSZ`.

2. **Identity — agent / run / authority** (who produced this outcome)
   - `identity`: `agent_id` (`agent_` + lowercase hex ≥ 8), optional `display_name`,
     optional `version` (free-form string).
   - `run`: `run_id` (`run_` + lowercase hex ≥ 8), `started_at`, optional
     `ended_at` (both UTC `Z` timestamps).
   - `authority`: `authority_id` (`auth_` + lowercase hex ≥ 8), `scope` (what the
     authority authorized, e.g. `"outcome-pricing:ticket-123"`, ≤ 120 chars),
     optional `delegated_from` (authority id that delegated this one).
   This is the cross-run attribution axis: every evidence row resolves back to
   exactly one `(agent_id, run_id)` under one `authority_id`.

3. **Outcome pairing resolution** (which outcome record does this receipt attach to)
   - `pairing.outcome_record_id`: `outcome_` + lowercase hex ≥ 8.
   - `pairing.resolution_method`: enum — `explicit_id` (both sides quote the same
     record id), `ticket_link` (resolved via a ticket-system record),
     `time_window` (single outcome in window), `manual` (human asserted),
     `unresolved`.
   - `pairing.resolved`: boolean. `false` only with `resolution_method: unresolved`
     (validator enforces both directions).
   - `pairing.reopen_count`: integer ≥ 0 — how many times the outcome record was
     reopened (measured at emit time).
   - `pairing.recurrence`: `recurring` (bool), `recurrence_count` (integer ≥ 0,
     0 unless `recurring` is true), `window_days` (number > 0) — the reopen or
     recurrence measurement window in days.

4. **External anchor** (outcome recorded outside both parties' systems, where possible)
   - `external_anchor.anchor_present`: bool.
   - `external_anchor.anchor_ref`: string ≤ 200 chars; required iff `anchor_present`
     is true (validator enforces).
   - `external_anchor.recorded_outside_both_parties`: bool — true when the anchor
     lives in a system neither party controls (stronger dispute position).
   Receipts MUST NOT require an external anchor; absence is legal and lowers the
     verdict ceiling to at most `UNVERIFIABLE` only when combined with no pinned
     anchor (see verdicts below).

5. **Baseline reference** (what "before" looked like)
   - `baseline.baseline_id`: `base_` + lowercase hex ≥ 8.
   - `baseline.captured_at`: UTC `Z` timestamp.
   - `baseline.metric_sha256`: 64 lowercase hex — SHA-256 of the canonical
     (JCS) metric snapshot the outcome is measured against.

6. **Evidence rows**
   - `evidence`: array, ≥ 1 row. Each row: `seq` (integer ≥ 1, rows are ordered
     by `seq`, no gaps or duplicates — validator enforces), `kind` enum
     (`log`, `ticket`, `metric`, `document`, `signature`), `source` (≤ 200 chars,
     names the system the row came from), `observed_at` (UTC `Z`),
     `payload_sha256` (64 lowercase hex — hash of that row's evidence payload;
     payload bytes are carried out-of-band by the emitter, never in the receipt).
   Evidence rows are the leaves of the chain: each row's hash is
   `SHA-256(JCS(row))`, so re-ordering or editing any row breaks the chain.

7. **Canonicalization + hash chain**
   - `chain.canonicalization`: const `"JCS-RFC8785"` (RFC 8785 JSON Canonical
     Schema). All hashing inputs are JCS canonical bytes.
   - `chain.hash_algorithm`: const `"SHA-256"`.
   - `chain.prev_receipt_hash`: 64 lowercase hex, or JSON `null` for the first
     receipt in a chain.
   - `chain.receipt_hash`: 64 lowercase hex — the receipt's own hash (computed
     over the receipt body EXCLUDING this field; see hashing rules).
   - `chain.leaf_hashes`: array of ≥ 1 64-lowercase-hex strings — the ordered
     `SHA-256(JCS(evidence_row))` values, in `seq` order.

8. **Batch + Merkle root**
   - `batch.batch_id`: `batch_` + lowercase hex ≥ 8.
   - `batch.leaf_count`: integer ≥ 1 — number of receipts whose `receipt_hash`
     values are the Merkle leaves of this batch.
   - `batch.merkle_root`: 64 lowercase hex.

9. **Verdict** (three-valued)
   - `verdict.value`: enum `MATCH` | `DRIFT` | `UNVERIFIABLE`.
   - `verdict.checked_at`: UTC `Z`.
   - `verdict.reasons`: array of short strings (≤ 120 chars each), free-form;
     for `DRIFT` the first reason SHOULD name the first broken element.

10. **Pinned trust anchor**
    - `trust_anchor.algorithm`: enum `Ed25519` | `pinned-sha256`.
    - `trust_anchor.key_fingerprint`: 64 lowercase hex (SHA-256 of the public
      key bytes).
    - `trust_anchor.pinned_out_of_band`: bool — true when the fingerprint was
      obtained out-of-band (not from either party's served metadata).
    - `trust_anchor.anchor_ref`: string ≤ 200 chars, optional (where the pin is
      published, e.g. a git tag URL).

## Hashing rules (normative for episodes 2–3)

Let `JCS(x)` be the RFC 8785 canonical byte string of value `x`.

1. **Leaf hashes**: for evidence row `r_i` (in `seq` order),
   `leaf_i = SHA256(JCS(r_i))`. `chain.leaf_hashes` is exactly these values,
   in order. A signature evidence row (kind `signature`, see signing rules)
   is a leaf like any other row and is included in `chain.leaf_hashes`.
2. **Receipt hash**: build `body` = the receipt object with the DERIVED
   fields removed: `chain.receipt_hash`, `chain.prev_receipt_hash`, and
   `batch.merkle_root` (all three are derived from other hashes or from the
   batch composition, so hashing them would be circular; `prev_receipt_hash`
   linkage is protected because any edit of it changes nothing in `body`, but
   an edit of any covered field changes `receipt_hash`, and a forged prev
   pointer fails signature/verification cross-checks in practice — see
   episode-2 amendment note below). `receipt_hash = SHA256(prev_receipt_hash_bytes || JCS(body))`
   where `prev_receipt_hash_bytes` is the ASCII hex string of `prev_receipt_hash`, or
   the 64 ASCII zeros `0*64` for a genesis receipt (`prev_receipt_hash: null`).
   Verification recomputes this and compares; any edit changes it.
   Episode-2 amendment (C-0375): `batch.leaf_count` and `batch.batch_id` are
   INSIDE the hashed body and must be set at emit time, before hashing;
   `finalize_batch` writes only `merkle_root`.
3. **Batch Merkle root**: leaves = the `receipt_hash` values of the batch's
   receipts in emission order. Pairwise SHA-256 of concatenation of the two
   32-byte hashes; odd nodes are promoted unchanged; if the leaf list is a
   single node, that node IS the root (no self-hash). `batch.leaf_count` equals
   the leaf count. Because the root is derived FROM receipt hashes and the
   receipt hash covers the body, `batch.merkle_root` is excluded from the
   hashed body (rule 2) — writing it after hashing never invalidates
   `receipt_hash`.
4. **External anchor**: the anchor's own record id/hash is recorded in
   `anchor_ref` only; the receipt does not re-hash external systems.

## Signing rules (episode-2 amendment, C-0375)

Ed25519 signing is not implementable in pure stdlib (no EC crypto in the
standard library; network use is forbidden for this artifact), so the MVP
signature is **HMAC-SHA256** keyed by a local key file (never network):

- The signature is recorded as an evidence row (`kind: "signature"`, legal in
  `schema.json`) whose `payload_sha256` IS the signature hex; the row
  participates in the leaf chain like any other row.
- Signing scope ("signing attributes") = the receipt body minus the derived
  fields (`chain.receipt_hash`, `chain.prev_receipt_hash`,
  `batch.merkle_root`) and minus signature rows, with `chain.leaf_hashes`
  covering only the NON-signature rows (the scope is determined before the
  signature row exists — COSE-style, no self-reference).
- Emission order: build the receipt with prev pointer + trust_anchor
  fingerprint set → sign the scope → append the signature row → recompute
  `leaf_hashes` + `receipt_hash` → finalize the batch root.
- `trust_anchor.algorithm` is `pinned-sha256` for signed MVP receipts;
  `key_fingerprint` = SHA-256 of the key bytes. `Ed25519` remains in the
  schema enum for a future episode that may add a crypto backend.
- `pinned_out_of_band` defaults to false at emit: the pin must be established
  out-of-band by the operator; emitting `true` asserts that without basis.

## Verdict semantics

- `MATCH` — verifier could recompute the full chain (evidence leaves, receipt
  hash, batch root) AND the pinned trust anchor key verifies signatures/claims,
  AND pairing is resolved.
- `DRIFT` — at least one recomputation disagrees (tampering or divergence),
  or an authority/identity check fails.
- `UNVERIFIABLE` — not enough evidence to decide (missing anchor, unpinned key,
  unresolved pairing, evidence payload unavailable offline).

A verifier MUST NOT collapse `UNVERIFIABLE` into failure: dispute workflows treat
it as "ask for more evidence", never as fraud.

## Validation contract (`validate_schema.py`)

- `python3 validate_schema.py` (no args): self-test mode. Validates
  `fixtures/valid.json` (must PASS) and `fixtures/invalid.json` (must FAIL with
  ≥ 1 reported error), prints both outcomes, exits 0 iff both behaviors hold.
- `python3 validate_schema.py PATH...`: validates each path against
  `schema.json`; exits 0 only if all pass, non-zero (exit 1) if any fails or a
  file is unreadable.
- The validator implements the JSON-Schema subset used by `schema.json`
  (`type`, `required`, `properties`, `additionalProperties`, `const`, `enum`,
  `pattern`, `minLength`, `maxLength`, `minimum`, `maximum`, `items`,
  `minItems`) plus three cross-field rules: resolved⇄unresolved consistency,
  `recurrence_count == 0` unless `recurring`, and strictly-ascending gapless
  evidence `seq`. Stdlib only.

## Out of scope for this episode

Signature emission/verification code (episode 2, C-0375), bundle files,
distribution packaging, connector integration (episode 3).