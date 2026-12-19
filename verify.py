#!/usr/bin/env python3
"""Heartwood attribution receipts — offline emitter + verifier (stdlib only).

Episode 2 of 3 (card C-0375), implements spec.md (episode 1, C-0374):
  * JCS canonical bytes before hashing (RFC 8785, stdlib implementation)
  * SHA-256 evidence-leaf chain + receipt hash chain (prev_receipt_hash pointer)
  * Merkle root per batch over receipt hashes
  * three-valued verdicts: MATCH / DRIFT / UNVERIFIABLE (never collapsed)
  * signing: keyed HMAC-SHA256 with a local key file, never network

SIGNATURE CONVENTION (spec.md amended in the same commit):
Ed25519 signing is not implementable in pure stdlib (no EC crypto in the
standard library; network use is forbidden), so the MVP signature is
HMAC-SHA256 over JCS canonical bytes of a "signing attributes" object:
{identity, run, authority, pairing, external_anchor, baseline, evidence
rows EXCLUDING signature rows, chain minus receipt_hash}. The signature
hex is recorded as an evidence row (kind "signature", already legal in
schema.json) whose payload_sha256 IS that hex; the row participates in the
leaf chain like any other row and is covered by receipt_hash, but is
excluded from the signature's own signing attributes (no self-reference).
Verification recomputes the same attributes object and compares. Unsigned
receipts verify as UNVERIFIABLE — never DRIFT, never failure.

MERKLE CIRCULARITY NOTE: batch.merkle_root is derived FROM receipt_hash
values (spec rule 3), while receipt_hash covers the receipt body — so
batch.merkle_root is EXCLUDED from the hashed body, exactly like
chain.receipt_hash. Single-receipt batch: root == receipt_hash (spec rule 3
single-node case). Multi-receipt batches: roots are computed after all
receipt hashes exist, then written into each receipt's batch.merkle_root.

Usage:
    python3 receipts.py emit EVIDENCE.jsonl IDENTITY.json [OUT.json] [--key KEYFILE]
    python3 receipts.py verify RECEIPT.json [--key KEYFILE] [--pinned SHA256]
"""

import hashlib
import hmac
import json
import re
import sys
from datetime import datetime, timezone

RECEIPT_FORMAT = "heartwood-attribution-receipt"
RECEIPT_VERSION = 1
GENESIS_PREV = "0" * 64
SIGNATURE_KIND = "signature"  # evidence kind already allowed by schema.json

TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

MATCH, DRIFT, UNVERIFIABLE = "MATCH", "DRIFT", "UNVERIFIABLE"


# ---------------------------------------------------------------- JCS (RFC 8785 subset)

def _ser(v):
    """Canonical JSON serializer for the value domain receipts use.
    ASCII-only strings (receipts carry ASCII ids/sources; evidence payloads
    are out-of-band by design)."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        if any(ord(c) > 127 for c in v):
            raise ValueError("JCS emitter requires ASCII strings")
        return json.dumps(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        r = repr(v)
        if v != v or v in (float("inf"), float("-inf")) or "e" in r or "E" in r:
            raise ValueError("JCS float not in canonical range: %r" % v)
        return r
    if isinstance(v, list):
        return "[" + ",".join(_ser(i) for i in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k) + ":" + _ser(v[k]) for k in sorted(v)) + "}"
    raise TypeError("unsupported JCS value type: %r" % type(v).__name__)


def jcs_bytes(value):
    """RFC 8785 canonical UTF-8 bytes of a JSON value."""
    return _ser(value).encode("utf-8")


def sha256_hex(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p if isinstance(p, bytes) else str(p).encode("utf-8"))
    return h.hexdigest()


def _now_ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _content_id(prefix, material, token_len):
    """Content-derived id token: deterministic given the same inputs."""
    return prefix + hashlib.sha256(material.encode("utf-8")).hexdigest()[:token_len]


# ---------------------------------------------------------------- hashing core

def leaf_hashes_of(rows):
    """Spec rule 1: leaf_i = SHA256(JCS(evidence_row_i)), in seq order."""
    return [sha256_hex(jcs_bytes(r)) for r in rows]


def _hashable_body(receipt):
    """Body covered by receipt_hash: everything except chain.receipt_hash
    and batch.merkle_root (both derived-from hashes; see module note)."""
    body = {k: v for k, v in receipt.items() if k != "chain"}
    body["chain"] = {k: v for k, v in receipt["chain"].items() if k != "receipt_hash"}
    body["batch"] = {k: v for k, v in receipt["batch"].items() if k != "merkle_root"}
    return body


def compute_receipt_hash(receipt):
    """Spec rule 2: SHA256(prev_ascii || JCS(body)); genesis prev = 64 zeros."""
    prev = receipt["chain"].get("prev_receipt_hash")
    prev_ascii = GENESIS_PREV if prev is None else str(prev)
    return sha256_hex(prev_ascii.encode("ascii"), jcs_bytes(_hashable_body(receipt)))


def merkle_root(leaf_hexes):
    """Spec rule 3: pairwise SHA-256 of concatenated 32-byte hashes; odd
    nodes promoted; a single leaf IS the root."""
    level = [bytes.fromhex(x) for x in leaf_hexes]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(hashlib.sha256(level[i] + level[i + 1]).digest())
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


def finalize_batch(receipts, batch_id=None):
    """Write batch.merkle_root on every receipt of the batch. merkle_root is
    the only batch field outside the hashed body, so writing it never
    invalidates receipt_hash. leaf_count and batch_id must already be set
    at emit time (they are inside the body); a differing batch_id here is
    rejected. Returns the root."""
    if batch_id is not None:
        existing = {r["batch"].get("batch_id") for r in receipts}
        if existing != {batch_id}:
            raise SystemExit("finalize_batch: batch_id changes after receipt_hash was computed "
                             "(existing=%r requested=%r) — set batch_id at emit time instead"
                             % (sorted(existing), batch_id))
    root = merkle_root([r["chain"]["receipt_hash"] for r in receipts])
    for r in receipts:
        r["batch"]["merkle_root"] = root
    return root


# ---------------------------------------------------------------- signing (HMAC-SHA256, local key file)

def key_fingerprint(key_bytes):
    return hashlib.sha256(key_bytes).hexdigest()


def load_key_file(path):
    """Local signing key file (NEVER fetched over network). JSON {"key": ...}
    or raw text; hex strings decode to bytes, anything else is UTF-8."""
    with open(path, "r", encoding="utf-8") as f:
        txt = f.read().strip()
    key = None
    try:
        obj = json.loads(txt)
        if isinstance(obj, dict):
            key = obj.get("key")
    except json.JSONDecodeError:
        pass
    if key is None:
        key = txt
    if not isinstance(key, str) or not key:
        raise SystemExit("key file %s: unsupported content" % path)
    if len(key) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in key):
        return bytes.fromhex(key)
    return key.encode("utf-8")


def _signing_attributes(receipt):
    """Object the HMAC covers. Scope = receipt body minus the derived fields
    (chain.receipt_hash, chain.prev_receipt_hash, batch.merkle_root) and
    minus signature evidence rows; chain.leaf_hashes in scope covers ONLY
    the non-signature rows (determined before the signature row exists).
    Edits to identity, pairing, evidence rows, baseline, trust_anchor or
    verdict invalidate the signature; the signature row itself is protected
    by receipt_hash (it is an evidence leaf)."""
    body = _hashable_body(receipt)
    body["chain"] = {k: v for k, v in body["chain"].items() if k != "prev_receipt_hash"}
    nonsig = [r for r in body.get("evidence", []) if r.get("kind") != SIGNATURE_KIND]
    body["evidence"] = nonsig
    body["chain"]["leaf_hashes"] = leaf_hashes_of(nonsig)
    return body


def split_signature_row(receipt):
    rows = [r for r in receipt.get("evidence", []) if r.get("kind") == SIGNATURE_KIND]
    return rows[-1] if rows else None


def sign_receipt(receipt, key_bytes):
    return hmac.new(key_bytes, jcs_bytes(_signing_attributes(receipt)), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- emit

def load_evidence_rows(path):
    """JSONL -> schema-shaped evidence rows. Each line needs seq, kind,
    source, observed_at, plus payload_sha256 or payload_bytes (hashed here).
    Extra keys dropped; rows sorted by seq; seqs must be 1..N gapless."""
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                raise SystemExit("evidence line %d: bad JSON: %s" % (ln, e))
            row = {
                "seq": int(obj["seq"]),
                "kind": str(obj["kind"]),
                "source": str(obj["source"]),
                "observed_at": str(obj["observed_at"]),
            }
            if "payload_sha256" in obj:
                row["payload_sha256"] = str(obj["payload_sha256"])
            elif "payload_bytes" in obj:
                raw = obj["payload_bytes"]
                if isinstance(raw, str):
                    raw = raw.encode("utf-8")
                row["payload_sha256"] = hashlib.sha256(raw).hexdigest()
            else:
                raise SystemExit("evidence line %d: needs payload_sha256 or payload_bytes" % ln)
            if not TS_RE.match(row["observed_at"]):
                raise SystemExit("evidence line %d: bad observed_at" % ln)
            if not HEX64_RE.match(row["payload_sha256"]):
                raise SystemExit("evidence line %d: bad payload_sha256" % ln)
            rows.append(row)
    rows.sort(key=lambda r: r["seq"])
    seqs = [r["seq"] for r in rows]
    if not seqs or seqs != list(range(1, len(seqs) + 1)):
        raise SystemExit("evidence seqs must be 1..N gapless; got %r" % seqs)
    return rows


def emit_receipt(rows, identity, prev_receipt_hash=None, created_at=None,
                 batch_id=None, batch_size=1):
    """Build one receipt dict. Verdict is a placeholder — verdicts are
    verifier-owned. finalize_batch() fills batch.merkle_root (the only batch
    field outside the hashed body). batch_size is set HERE, before hashing,
    because leaf_count is inside the hashed body."""
    if not rows:
        raise SystemExit("emit needs at least 1 evidence row")
    if batch_size < 1:
        raise SystemExit("batch_size must be >= 1")
    created_at = created_at or _now_ts()
    leaves = leaf_hashes_of(rows)
    material = json.dumps([created_at, identity.get("run", {}).get("run_id"),
                           rows[0]["seq"], rows[-1]["seq"], leaves[0]])
    receipt = {
        "receipt_format": RECEIPT_FORMAT,
        "receipt_version": RECEIPT_VERSION,
        "receipt_id": _content_id("rec_", material, 32),
        "created_at": created_at,
        "identity": {k: identity[k] for k in ("agent_id", "display_name", "version") if k in identity},
        "run": {k: identity["run"][k] for k in ("run_id", "started_at", "ended_at") if k in identity.get("run", {})},
        "authority": {k: identity["authority"][k] for k in ("authority_id", "scope", "delegated_from") if k in identity.get("authority", {})},
        "pairing": identity["pairing"],
        "external_anchor": identity.get("external_anchor",
                                        {"anchor_present": False, "recorded_outside_both_parties": False}),
        "baseline": identity["baseline"],
        "evidence": list(rows),
        "chain": {
            "canonicalization": "JCS-RFC8785",
            "hash_algorithm": "SHA-256",
            "prev_receipt_hash": prev_receipt_hash,
            "receipt_hash": None,
            "leaf_hashes": leaves,
        },
        "batch": {"batch_id": batch_id or _content_id("batch_", material[:32], 32),
                  "leaf_count": batch_size, "merkle_root": None},
        "verdict": {"value": UNVERIFIABLE, "checked_at": created_at,
                    "reasons": ["not yet verified (verdict is verifier-owned)"]},
        "trust_anchor": identity.get("trust_anchor",
                                    {"algorithm": "pinned-sha256", "key_fingerprint": "0" * 64,
                                     "pinned_out_of_band": False}),
    }
    receipt["chain"]["receipt_hash"] = compute_receipt_hash(receipt)
    return receipt


def sign_and_finalize(rows, identity, key_bytes, prev_receipt_hash=None,
                      created_at=None, batch_id=None, batch_size=1,
                      pin_out_of_band=False):
    """Emit a SIGNED receipt, COSE-style ordering:
      1. build the full receipt WITH prev pointer, batch_size and key
         fingerprint already set (no signature row yet);
      2. sign the JCS of the signing-attributes scope (non-signature
         evidence rows, leaf_hashes over those rows, no prev/receipt_hash/
         merkle_root);
      3. append the signature evidence row (payload_sha256 = signature hex);
      4. recompute leaf_hashes + receipt_hash (the sig row is a leaf);
      5. finalize the batch (writes only merkle_root, outside the body).
    batch_id/batch_size are INSIDE the hashed body: pass explicit stable
    values for multi-receipt batches. pin_out_of_band defaults False: the
    pin must be established out-of-band by the operator."""
    base = emit_receipt(rows, identity, prev_receipt_hash=prev_receipt_hash,
                        created_at=created_at, batch_id=batch_id, batch_size=batch_size)
    base["trust_anchor"] = dict(base["trust_anchor"],
                                key_fingerprint=key_fingerprint(key_bytes),
                                pinned_out_of_band=bool(pin_out_of_band))
    sig_hex = sign_receipt(base, key_bytes)
    sig_row = {
        "seq": len(base["evidence"]) + 1,
        "kind": SIGNATURE_KIND,
        "source": "hmac-sha256:" + key_fingerprint(key_bytes)[:16],
        "observed_at": base["created_at"],
        "payload_sha256": sig_hex,
    }
    base["evidence"].append(sig_row)
    base["chain"]["leaf_hashes"] = leaf_hashes_of(base["evidence"])
    base["chain"]["receipt_hash"] = compute_receipt_hash(base)
    finalize_batch([base], batch_id=batch_id)
    return base


# ---------------------------------------------------------------- verify

def _shape_errors(receipt):
    errs = []
    if not isinstance(receipt, dict):
        return ["receipt is not a JSON object"]
    if receipt.get("receipt_format") != RECEIPT_FORMAT:
        errs.append("bad receipt_format")
    if not isinstance(receipt.get("evidence"), list) or not receipt["evidence"]:
        errs.append("evidence missing or empty")
    chain = receipt.get("chain")
    if not isinstance(chain, dict):
        errs.append("chain missing")
    elif not HEX64_RE.match(str(chain.get("receipt_hash", ""))):
        errs.append("chain.receipt_hash malformed")
    if not isinstance(receipt.get("batch"), dict):
        errs.append("batch missing")
    return errs


def _ceiling(receipt, reasons, default, note=None):
    """Verdict ceiling rules: unresolved pairing or unpinned trust anchor
    cap at UNVERIFIABLE — never DRIFT, never collapsed to failure."""
    if note:
        reasons.append(note)
    pairing = receipt.get("pairing", {})
    if not pairing.get("resolved"):
        return UNVERIFIABLE, reasons + ["pairing unresolved"]
    ta = receipt.get("trust_anchor", {})
    if not ta.get("pinned_out_of_band"):
        return UNVERIFIABLE, reasons + ["trust anchor not pinned out-of-band"]
    return default, reasons


def verify_receipt(receipt, key_bytes=None, pinned_fingerprint=None, batch_leaves=None):
    """Offline verification -> (value, reasons); value in MATCH/DRIFT/
    UNVERIFIABLE. batch_leaves: sibling receipt hashes for Merkle recompute
    (default: single-leaf batch = this receipt's own hash)."""
    errs = _shape_errors(receipt)
    if errs:
        return UNVERIFIABLE, errs  # not enough to decide; never "failure"
    reasons = []
    chain = receipt["chain"]

    # 1. evidence leaf chain (spec rule 1)
    try:
        computed = leaf_hashes_of(receipt["evidence"])
    except (TypeError, ValueError) as e:
        return UNVERIFIABLE, ["cannot recompute leaves: %s" % e]
    if computed != chain.get("leaf_hashes"):
        return DRIFT, ["firstBreak: evidence leaf chain diverges (row edited, reordered, or leaf list edited)"]
    reasons.append("evidence chain recomputed (%d leaves)" % len(computed))

    # 2. receipt hash vs prev pointer (spec rule 2)
    recomputed = compute_receipt_hash(receipt)
    if recomputed != chain.get("receipt_hash"):
        return DRIFT, ["firstBreak: receipt_hash diverges (body or prev pointer edited)"]
    reasons.append("receipt hash recomputed")

    # 3. batch merkle root (spec rule 3)
    leaves = [bytes.fromhex(x) for x in (batch_leaves or [chain["receipt_hash"]])]
    if merkle_root([x.hex() for x in leaves]) != receipt["batch"].get("merkle_root") \
            or receipt["batch"].get("leaf_count") != len(leaves):
        return DRIFT, ["firstBreak: batch merkle root diverges"]
    reasons.append("merkle root recomputed")

    # 4. signature + pinning ceiling
    sig_row = split_signature_row(receipt)
    if sig_row is None:
        return _ceiling(receipt, reasons, UNVERIFIABLE, "UNSIGNED receipt: no signature to verify")
    if key_bytes is None:
        return UNVERIFIABLE, reasons + ["signature present but no local key file for verification"]
    expected = sign_receipt(receipt, key_bytes)
    if expected != sig_row.get("payload_sha256"):
        return DRIFT, ["firstBreak: signature does not verify with provided key"]
    fp = key_fingerprint(key_bytes)
    if receipt.get("trust_anchor", {}).get("key_fingerprint") != fp:
        return DRIFT, ["firstBreak: key fingerprint does not match trust_anchor pin"]
    if pinned_fingerprint is not None and pinned_fingerprint != fp:
        return DRIFT, ["firstBreak: provided pin does not match key fingerprint"]
    reasons.append("signature verified (HMAC-SHA256); fingerprint matches trust_anchor")

    # 5. resolved pairing + out-of-band pin => MATCH
    return _ceiling(receipt, reasons, MATCH,
                    "pairing resolved via %s" % receipt.get("pairing", {}).get("resolution_method"))


# ---------------------------------------------------------------- CLI

def cmd_emit(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    rows = load_evidence_rows(argv[0])
    with open(argv[1], "r", encoding="utf-8") as f:
        identity = json.load(f)
    key_bytes = None
    for i, a in enumerate(argv):
        if a == "--key" and i + 1 < len(argv):
            key_bytes = load_key_file(argv[i + 1])
    out = next((a for a in argv[2:] if not a.startswith("--")), None)
    if key_bytes is None:
        receipt = emit_receipt(rows, identity)
        finalize_batch([receipt])
    else:
        receipt = sign_and_finalize(rows, identity, key_bytes)
    text = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(text)
        print("wrote %s receipt_hash=%s" % (out, receipt["chain"]["receipt_hash"]))
    else:
        print(text, end="")
    return 0


def cmd_verify(argv):
    if len(argv) < 1:
        print(__doc__)
        return 2
    with open(argv[0], "r", encoding="utf-8") as f:
        receipt = json.load(f)
    key_bytes = None
    pinned = None
    for i, a in enumerate(argv):
        if a == "--key" and i + 1 < len(argv):
            key_bytes = load_key_file(argv[i + 1])
        if a == "--pinned" and i + 1 < len(argv):
            pinned = argv[i + 1]
    value, reasons = verify_receipt(receipt, key_bytes=key_bytes, pinned_fingerprint=pinned)
    print(value)
    for r in reasons:
        print("  - %s" % r)
    return 0 if value != DRIFT else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in ("emit", "verify"):
        print(__doc__)
        return 2
    return cmd_emit(argv[1:]) if argv[0] == "emit" else cmd_verify(argv[1:])


if __name__ == "__main__":
    sys.exit(main())