"""Build the canonical corpus from pinned samples and deterministic OpenSSL signatures."""

import argparse
import hashlib
import subprocess
from pathlib import Path

from corpus_io import (
    BENCH_SOURCE,
    CORPUS,
    GROUPS,
    VALID_RSP,
    WORST_RSP,
    checksums,
    decode,
    json_line,
    read_acvp,
    read_rsp,
    validate,
    verify_bench_inventory,
    verify_inventory,
)
from openssl_oracle import OpenSSLOracle, available, scratch_directory
from oracle import verify_internal, verify_pure

# FIPS 205 HashSLH-DSA OIDs and fixed SHAKE output lengths.
PREHASH = {
    "SHA2-224": ("sha224", 4, None),
    "SHA2-256": ("sha256", 1, None),
    "SHA2-384": ("sha384", 2, None),
    "SHA2-512": ("sha512", 3, None),
    "SHA2-512/224": ("sha512_224", 5, None),
    "SHA2-512/256": ("sha512_256", 6, None),
    "SHA3-224": ("sha3_224", 7, None),
    "SHA3-256": ("sha3_256", 8, None),
    "SHA3-384": ("sha3_384", 9, None),
    "SHA3-512": ("sha3_512", 10, None),
    "SHAKE-128": ("shake_128", 11, 32),
    "SHAKE-256": ("shake_256", 12, 64),
}


def unhex(value):
    return bytes.fromhex(value.removeprefix("0x"))


def vector(name, source, pk, ctx, message, sig, expected, *, derived_from=None):
    row = {"id": name, "source": source, "expected": expected}
    if derived_from is not None:
        row["derived_from"] = derived_from
    row.update({field: "0x" + value.hex() for field, value in zip(
        ("pk", "ctx", "message", "sig"), (pk, ctx, message, sig), strict=True,
    )})
    validate("vector", row)
    return row


def prehash_payload(algorithm, message):
    name, oid, shake_length = PREHASH[algorithm]
    digest = hashlib.new(name, message)
    prehash = digest.digest() if shake_length is None else digest.digest(shake_length)
    return bytes.fromhex("06096086480165030402") + bytes((oid,)) + prehash


def add_acvp(groups, oracle):
    for group in (19, 20, 31):
        for row in read_acvp(f"sigver-tg{group}"):
            pk, ctx, message, sig = (unhex(row[key]) for key in ("pk", "context", "message", "signature"))
            if group == 19:
                encoded = bytes((0, len(ctx))) + ctx + message
            elif group == 20:
                encoded = bytes((1, len(ctx))) + ctx + prehash_payload(row["hashAlg"], message)
            else:
                encoded = message
            expected_internal = row["testPassed"]
            if (encoded != unhex(row["mPrime"]) or verify_internal(pk, encoded, sig) != expected_internal
                    or oracle.verify(pk, encoded, sig, internal=True) != expected_internal):
                raise ValueError(f'ACVP Algorithm 20 mismatch for {row["id"]}')
            if group == 19:
                if ctx:
                    groups["pure-context"].append(vector(row["id"], "acvp", pk, ctx, message, sig, expected_internal))
                else:
                    groups["pure-empty"].append(vector(row["id"], "acvp", pk, ctx, message, sig, expected_internal))
            else:
                groups["domain-negatives"].append(vector(row["id"], "acvp", pk, ctx, message, sig, False))
            if ctx and (group == 19 or expected_internal):
                target = "pure-empty" if group == 19 else "domain-negatives"
                groups[target].append(vector(
                    row["id"] + "-empty", "acvp-derived", pk, b"", message, sig, False, derived_from=row["id"],
                ))


def keccak(data):
    return unhex(subprocess.check_output(["cast", "keccak", "0x" + data.hex()], text=True).strip())


def word(value):
    return value.to_bytes(32, "big")


def module_digests():
    # The Foundry harness installs module runtime and account code at these addresses.
    domain = keccak(keccak(b"glaux.arc.pqmodule.v2") + word(2) + word(31337) + word(0xA110) + word(0x1D19472DBF94A46A94C6B9D89862C4B2D2AE2F32))
    transfer_type = keccak(b"ArcPqTransfer(bytes32 domain,address asset,address to,uint256 amount,uint256 nonce,uint256 validUntil)")
    message_type = keccak(b"ArcPqMessage(bytes32 domain,bytes32 hash)")
    transfer = keccak(transfer_type + domain + word(0) + word(0xA130) + word(25) + word(0) + word(2_000_000_000))
    message = keccak(message_type + domain + keccak(b"Arc module ERC-1271 fixture"))
    return {"transfer": transfer, "message": message}


def flip_last_bit(data):
    return data[:-1] + bytes((data[-1] ^ 1,))


def add_domains(negatives, oracle, pk, sk, message, sig):
    def sign_internal(encoded):
        signature = oracle.sign(sk, encoded, internal=True)
        if not (verify_internal(pk, encoded, signature) and oracle.verify(pk, encoded, signature, internal=True)):
            raise ValueError("internal fixture failed Algorithm 20 verification")
        return signature

    encoded = b"\0\0" + message
    if sign_internal(encoded) != sig:
        raise ValueError("deterministic Pure and internal encodings diverge")
    # Pure over OID || digest and HashSLH-DSA over message differ only in byte zero of M'.
    payload = prehash_payload("SHA2-256", message)
    prehash = b"\x01\x00" + payload
    hashed = sign_internal(prehash)
    negatives.extend((
        vector("internal-raw-as-pure", "openssl", pk, b"", message, sign_internal(message), False),
        vector("internal-encoded-as-pure", "openssl", pk, b"", message, sig, True),
        vector("internal-double-encoded", "derived", pk, b"", encoded, sig, False),
        vector("internal-missing-length", "openssl", pk, b"", message, sign_internal(b"\0" + message), False),
        vector("prehash-sha256-as-pure", "openssl", pk, b"", message, hashed, False),
        vector("prehash-payload-as-pure", "derived", pk, b"", payload, hashed, False),
        vector("prehash-double-encoded", "derived", pk, b"", prehash, hashed, False),
        vector("pure-prehash-payload", "openssl", pk, b"", payload, oracle.sign(sk, payload), True),
    ))


def add_openssl(groups, oracle):
    fixture_keys = sorted(
        ((unhex(row["pk"]), unhex(row["sk"])) for row in read_acvp("keygen-tg01")[:2]),
        key=lambda pair: pair[0],
    )
    pk, sk = fixture_keys[0]
    empty = groups["pure-empty"]
    contextual = groups["pure-context"]
    malformed = groups["malformed"]
    for length in (0, 1, 31, 32, 33, 64, 65, 1024):
        message = bytes(i % 256 for i in range(1, length + 1))
        sig = oracle.sign(sk, message)
        empty.append(vector(f"openssl-message-{length}", "openssl", pk, b"", message, sig, True))
        if length == 0:
            empty.append(vector("message-0-bad-signature", "derived", pk, b"", message, flip_last_bit(sig), False))
        elif length in (65, 1024):
            empty.append(vector(f"message-{length}-last-bit", "derived", pk, b"", flip_last_bit(message), sig, False))
    message = b"\0" + bytes(range(1, 32))
    sig = oracle.sign(sk, message)
    empty.append(vector("openssl-leading-zero", "openssl", pk, b"", message, sig, True))

    for length in (1, 21, 255):
        ctx = bytes(range(length))
        bound = oracle.sign(sk, message, ctx)
        contextual.extend((
            vector(f"context-{length}-empty", "openssl", pk, b"", message, sig, True),
            vector(f"context-{length}-bound", "openssl", pk, ctx, message, bound, True),
            vector(f"context-{length}-stripped", "derived", pk, b"", message, bound, False),
            vector(f"context-{length}-injected", "derived", pk, ctx, message, sig, False),
            vector(f"context-{length}-changed", "derived", pk, flip_last_bit(ctx), message, bound, False),
        ))
        if length == 255:
            malformed.append(vector("context-256-extended", "derived", pk, ctx + b"\xff", message, bound, False))

    add_domains(groups["domain-negatives"], oracle, pk, sk, message, sig)

    malformed.extend((
        vector("key-short", "derived", pk[:-1], b"", message, sig, False),
        vector("key-long", "derived", pk + b"\0", b"", message, sig, False),
        vector("signature-short", "derived", pk, b"", message, sig[:-1], False),
        vector("signature-long", "derived", pk, b"", message, sig + b"\0", False),
        # Moving the boundary keeps pk || sig || message byte-identical to a valid raw call.
        vector("key-short-signature-long", "derived", pk[:-1], b"", message, pk[-1:] + sig, False),
        vector("key-long-signature-short", "derived", pk + sig[:1], b"", message, sig[1:], False),
        vector("context-too-long", "derived", pk, bytes(256), message, sig, False),
        vector("message-truncated", "derived", pk, b"", message[:-1], sig, False),
        vector("fields-truncated", "derived", b"", b"", b"", sig[:16], False),
    ))

    for action, digest in module_digests().items():
        for index, (public, secret) in enumerate(fixture_keys):
            empty.append(vector(f"module-{action}-{index}", "openssl", public, b"", digest, oracle.sign(secret, digest), True))


def flip_bit(data, index):
    return data[:index] + bytes((data[index] ^ 1,)) + data[index + 1:]


def add_context_negatives(contextual, oracle):
    """Context and message boundary mutations of Pure signatures over contexts of 0, 1, 32 and 255 bytes.

    Keys come from fixed public seeds, so @noble/post-quantum and OpenSSL give byte-identical keys and
    deterministic signatures. The 34 rows match the pinned Noble-signed artifact at
    https://github.com/siriusthemaster/pq-measure/blob/23769305ac8707866a084b3a59a48a2cf0d2224e/slh/corpus/context-negatives.json
    (`ours-ctx{n}-{case}` -> `ctxneg-{n}-{case}`); the companion forum post at
    https://ethresear.ch/t/26423/2 describes different context lengths in prose.
    """
    message = bytes((7 * i + 3) % 256 for i in range(32))
    for length in (0, 1, 32, 255):
        seed = hashlib.sha512(f"ephemeral pq-measure slh corpus ctx{length}".encode()).digest()[:48]
        pk, sk = oracle.keygen(seed)
        ctx = bytes(0xA5 ^ i for i in range(length))
        sig = oracle.sign(sk, message, ctx)

        def add(case, context, signed, expected=False):
            source = "openssl" if case == "bound" else "derived"
            contextual.append(vector(f"ctxneg-{length}-{case}", source, pk, context, signed, sig, expected))

        add("bound", ctx, message, True)
        if not length:
            add("inject-00", b"\0", message)
            add("inject-01", b"\1", message)
            add("prefix-as-message", b"", b"\0\0" + message)
            continue
        add("stripped", b"", message)
        add("flip-first", flip_bit(ctx, 0), message)
        add("flip-last", flip_bit(ctx, length - 1), message)
        add("truncated", ctx[:-1], message)
        add("extended-00", ctx + b"\0", message)
        add("ctx-into-message", b"", ctx + message)
        add("boundary-left", ctx[:-1], ctx[-1:] + message)
        add("boundary-right", ctx + message[:1], message[1:])
        add("length-byte-in-message", b"", bytes((length,)) + ctx + message)


# SLH-DSA-SHA2-128s layout: n = 16, k = 14 FORS trees of height a = 12, d = 7 layers of height 9, WOTS len = 35.
SLH_N, SLH_K, SLH_A, SLH_D, SLH_HP, SLH_LEN = 16, 14, 12, 7, 9, 35
FORS_TREE = (1 + SLH_A) * SLH_N
FORS_START = SLH_N
HT_START = FORS_START + SLH_K * FORS_TREE
HT_LAYER = (SLH_LEN + SLH_HP) * SLH_N


def signature_regions():
    """(case, offset) pairs, each the last byte of one n-byte element of the signature."""
    last = SLH_N - 1
    regions = [("r", last)]
    for tree in (0, SLH_K - 1):
        base = FORS_START + tree * FORS_TREE
        regions.append((f"fors-{tree}-sk", base + last))
        regions.append((f"fors-{tree}-auth-{SLH_A - 1}", base + SLH_A * SLH_N + last))
    for layer in range(SLH_D):
        base = HT_START + layer * HT_LAYER
        regions.append((f"ht-{layer}-wots-0", base + last))
        regions.append((f"ht-{layer}-wots-{SLH_LEN - 1}", base + (SLH_LEN - 1) * SLH_N + last))
        regions.append((f"ht-{layer}-auth-{SLH_HP - 1}", base + (SLH_LEN + SLH_HP - 1) * SLH_N + last))
    if HT_START + SLH_D * HT_LAYER != 7856:
        raise ValueError("SLH-DSA-SHA2-128s signature layout does not add up to 7,856 bytes")
    return regions


def add_signature_regions(empty, pk, message, sig):
    """One bit flipped in each structural region of a valid signature, and in each half of the public key.

    A verifier that skips a hypertree layer, compares a truncated root, ignores R or misreads FORS
    indices accepts some of these. All must return false and still pay for a full verification.
    """
    for case, offset in signature_regions():
        empty.append(vector(f"flip-sig-{case}", "derived", pk, b"", message, flip_bit(sig, offset), False))
    for case, offset in (("seed-first", 0), ("seed-last", SLH_N - 1), ("root-first", SLH_N), ("root-last", 2 * SLH_N - 1)):
        empty.append(vector(f"flip-pk-{case}", "derived", flip_bit(pk, offset), b"", message, sig, False))


def add_bench_pairs(empty):
    baseline = read_rsp(VALID_RSP)
    for i, worst in enumerate(read_rsp(WORST_RSP)):
        valid = baseline[i]
        if (valid.pk, valid.message) != (worst.pk, worst.message):
            raise ValueError(f"mldsa-gas-bench key or message mismatch at count {i}")
        for kind, record in (("valid", valid), ("worst", worst)):
            empty.append(vector(f"andreolf-{kind}-{i}", BENCH_SOURCE, record.pk, b"",
                                record.message, record.sig, kind == "valid"))


def generate():
    groups = {name: [] for name in GROUPS}
    with scratch_directory() as scratch:
        oracle = OpenSSLOracle(Path(scratch))
        add_acvp(groups, oracle)
        add_openssl(groups, oracle)
        add_context_negatives(groups["pure-context"], oracle)
        control = {row["id"]: row for row in groups["pure-empty"]}["openssl-message-32"]
        pk, _, message, sig = decode(control)
        add_signature_regions(groups["pure-empty"], pk, message, sig)
        add_bench_pairs(groups["pure-empty"])
        for group in groups.values():
            for row in group:
                pk, ctx, message, sig = decode(row)
                verdict = verify_pure(pk, ctx, message, sig)
                if verdict != row["expected"] or oracle.verify(pk, message, sig, ctx) != verdict:
                    raise ValueError(f'Pure oracle mismatch for {row["id"]}')
    return {f"{group}.jsonl": "".join(map(json_line, rows)).encode() for group, rows in groups.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="regenerate in memory and compare every file")
    mode.add_argument("--verify", action="store_true", help="verify the checked-in inventory without OpenSSL")
    mode.add_argument("--check-if-available", action="store_true", help="check the inventory, then regenerate if supported")
    args = parser.parse_args()
    if args.verify or args.check or args.check_if_available:
        verify_inventory()
    else:
        verify_bench_inventory()
    if args.verify:
        print("Verified corpus, ACVP, mldsa-gas-bench and vendored verifier hashes. Fixtures were not regenerated.")
        return
    if args.check_if_available and not available():
        print("Verified corpus, ACVP, mldsa-gas-bench and vendored verifier hashes. SKIPPED fixture regeneration: "
              "OpenSSL 3.5+ with SLH-DSA is unavailable. Use REGENERATE=1 to require it.")
        return
    if not available():
        parser.error("corpus generation requires OpenSSL 3.5 or later with SLH-DSA enabled")
    files = generate()
    files["SHA256SUMS"] = checksums(files).encode()
    for name, data in files.items():
        path = CORPUS / name
        if args.check or args.check_if_available:
            if path.read_bytes() != data:
                raise ValueError(f"regenerated {name} differs")
        else:
            path.write_bytes(data)
    print(f"Verified Python and OpenSSL verdicts and {'checked' if args.check or args.check_if_available else 'wrote'} {len(files) - 1} corpus files")


if __name__ == "__main__":
    main()
