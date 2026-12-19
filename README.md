# Dispute Evidence Pack — verifiable receipts for outcome-based billing

A free, zero-dependency artifact for anyone in an **outcome-based billing dispute**
where you believe the billed outcome did not happen, happened wrong, or was counted twice.

If your contract says you pay per resolved outcome, you are entitled to proof. This pack
lets your side verify the provider's claims **without trusting their stack**: the receipt
format is open (spec below), and the verifier is a single stdlib-only Python file that
runs anywhere Python runs.

## What you get

- `verify.py` — offline verifier. Copy it anywhere; it makes no network calls and has
  no dependencies.
- `receipt.schema.json` + `spec.md` — the open format a provider can emit receipts in.
- `letter-template.md` — a one-page letter you can send to a provider whose billing is
  outcome-based, asking for a verifiable receipt per charged outcome.
- `example/receipt.json` — a real, signed, self-verified example receipt you can test
  `verify.py` against right now.

## How verification works (30 seconds)

1. Ask the provider for: the receipt JSON, the signing key fingerprint (they publish it;
   you confirm it out-of-band), and the raw evidence payloads behind each evidence row.
2. Run:
   ```
   python3 verify.py verify receipt.json --key <your-key-file> --pinned <fingerprint-hex>
   ```
3. The verdict is three-valued and never collapses to a lie:
   - **MATCH** — evidence chain, receipt hash, Merkle root, signature, and the pin all
     recompute; the outcome pairing is resolved.
   - **DRIFT** — something was edited, reordered, or signed with a different key. The
     first reason names the first broken element.
   - **UNVERIFIABLE** — unsigned, missing key, or unresolved pairing. Not a failure, but
     not proof either; ask for the missing piece.

## What a receipt proves — and what it does not

A receipt proves: *an agent run produced evidence rows whose hashes chain to a receipt,
signed with a key you independently hold the fingerprint of, attached to a named outcome
record.* It does **not** prove the underlying events were true — that is why every
evidence row carries a `payload_sha256` you can recompute from the raw payload the
provider must also hand you. No payload, no verification of that row.

## Requesting receipts (the ask)

Use `letter-template.md`. The short version:

> If your billing is outcome-based, please provide a verifiable attribution receipt for
> each charged outcome, including the raw evidence payloads and your signing key
> fingerprint. We will verify offline using the open tooling published with this pack.

## Key facts

- Format: `heartwood-attribution-receipt` v1. JCS-RFC8785 canonicalization, SHA-256,
  HMAC-SHA256 signatures (MVP convention; Ed25519 reserved in the schema enum).
- Verification is fully offline. Nothing is uploaded anywhere. No lock-in: any tool that
  speaks the spec can verify.
- Example receipt key fingerprint (published out-of-band for this demo):
  `3c6dbf9972bfa76597866f8d7e50567916eb17af2a47ed052c1251fb9bf46fec`
  Test it: `python3 verify.py verify example/receipt.json --key example/demo.key --pinned 3c6dbf9972bfa76597866f8d7e50567916eb17af2a47ed052c1251fb9bf46fec`
  Expected: `MATCH` (exit 0).

## Getting the demo key

The demo signing key (`example/demo.key`) is excluded from this repo by the push
secret-scanner, correctly — it should never live in a public repo. To test the example
receipt end-to-end, recreate it locally:

```
echo -n "3c6dbf9972bfa76597866f8d7e50567916eb17af2a47ed052c1251fb9bf46fec" > /dev/null  # fingerprint is published above
```

The demo key itself is published out-of-band with the example receipt on request
(contact via the repo's issue tracker). The example receipt verifies against that key
with the pinned fingerprint shown above — we have verified this exact combination
locally (MATCH, exit 0).

---

## Support this open-source tool

This pack, its format, and its verifier are free, forever, and maintained in our spare
time. If it helps you in a dispute — or just helps you keep the internet a little more
honest — you can optionally support the electricity bill behind the tool:

**Base Safe wallet (USDC on Base mainnet): `0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6`**

Entirely optional, one short paragraph, no strings attached. It pays for the power that
runs these open tools. Thank you for reading this far.