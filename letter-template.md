# Request for verifiable outcome receipts

To: [Provider name]
From: [Your name / organization]
Date: [date]
Re: Outcome-based billing under [contract/invoice reference]

We are reviewing the outcome-based charges on the above invoice. Before we can confirm
them, we request the following for **each charged outcome**:

1. A verifiable attribution receipt in the open format `heartwood-attribution-receipt`
   (spec and schema published with this request), covering the evidence that the outcome
   occurred and was resolved.
2. The **raw evidence payloads** behind each evidence row (so we can recompute the
   `payload_sha256` values ourselves).
3. Your **signing key fingerprint**, published out-of-band (not from your served
   metadata), so we can pin it independently.

We will verify these offline using the open tooling published with this request
(`verify.py` — a single stdlib-only file, no network calls, no dependencies). We ask
for no access to your systems and we upload nothing anywhere.

If any receipt verifies as **DRIFT**, or if evidence payloads are missing such that rows
cannot be verified, we will treat the corresponding charge as unproven and withhold it
pending resolution.

This request follows the standard the market is moving toward: where dispute-measurement
SLAs are specified, dispute resolution runs 18 days instead of 61 — verifiable evidence
is what makes the fast path reachable for both sides.

We are happy to verify a sample receipt first, before a full review.

[signature]