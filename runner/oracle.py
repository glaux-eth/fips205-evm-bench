"""FIPS 205 Algorithms 20 and 24 for SLH-DSA-SHA2-128s, using Python's SHA-256."""

from hashlib import sha256

PK_BYTES = 32
SIG_BYTES = 7856
N = 16
FORS_HEIGHT = 12
FORS_TREES = 14
XMSS_HEIGHT = 9
XMSS_LAYERS = 7
WOTS_LEN = 35

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS = range(5)


def address(layer, tree, kind, keypair=0, height_or_chain=0, index_or_step=0):
    """The 22-byte SHA2 compressed address."""
    return b"".join(value.to_bytes(size, "big") for value, size in (
        (layer, 1), (tree, 8), (kind, 1), (keypair, 4),
        (height_or_chain, 4), (index_or_step, 4),
    ))


def root_from_path(hash_node, node, path, index, layer, tree, kind, keypair=0):
    for height, start in enumerate(range(0, len(path), N), 1):
        sibling = path[start:start + N]
        children = sibling + node if index & 1 else node + sibling
        index >>= 1
        node = hash_node(address(layer, tree, kind, keypair, height, index), children)
    return node


def verify_internal(pk, encoded_message, sig, *, hash_fn=sha256):
    if len(pk) != PK_BYTES or len(sig) != SIG_BYTES:
        return False

    public_seed, public_root = pk[:N], pk[N:]
    prefix = public_seed + bytes(64 - N)

    def hash_node(adrs, payload):
        return hash_fn(prefix + adrs + payload).digest()[:N]

    randomness = sig[:N]
    inner = hash_fn(randomness + pk + encoded_message).digest()
    # H_msg uses MGF1-SHA256. One block supplies all 30 digest bytes.
    digest = hash_fn(randomness + public_seed + inner + bytes(4)).digest()
    fors_bits = int.from_bytes(digest[:21], "big")
    tree = int.from_bytes(digest[21:28], "big") & ((1 << 54) - 1)
    leaf = int.from_bytes(digest[28:30], "big") & ((1 << XMSS_HEIGHT) - 1)

    cursor = N
    fors_roots = []
    for i in range(FORS_TREES):
        shift = FORS_HEIGHT * (FORS_TREES - 1 - i)
        index = (i << FORS_HEIGHT) | ((fors_bits >> shift) & ((1 << FORS_HEIGHT) - 1))
        node = hash_node(address(0, tree, FORS_TREE, leaf, 0, index), sig[cursor:cursor + N])
        cursor += N
        path = sig[cursor:cursor + FORS_HEIGHT * N]
        cursor += FORS_HEIGHT * N
        fors_roots.append(root_from_path(hash_node, node, path, index, 0, tree, FORS_TREE, leaf))
    node = hash_node(address(0, tree, FORS_ROOTS, leaf), b"".join(fors_roots))

    for layer in range(XMSS_LAYERS):
        digits = [digit for byte in node for digit in (byte >> 4, byte & 15)]
        checksum = sum(15 - digit for digit in digits)
        digits.extend((checksum >> 8, (checksum >> 4) & 15, checksum & 15))
        chains = []
        for chain, start in enumerate(digits):
            value = sig[cursor:cursor + N]
            cursor += N
            for step in range(start, 15):
                value = hash_node(address(layer, tree, WOTS_HASH, leaf, chain, step), value)
            chains.append(value)
        node = hash_node(address(layer, tree, WOTS_PK, leaf), b"".join(chains))
        path = sig[cursor:cursor + XMSS_HEIGHT * N]
        cursor += XMSS_HEIGHT * N
        node = root_from_path(hash_node, node, path, leaf, layer, tree, TREE)
        leaf = tree & ((1 << XMSS_HEIGHT) - 1)
        tree >>= XMSS_HEIGHT
    return node == public_root


def verify_pure(pk, ctx, message, sig, *, hash_fn=sha256):
    return len(ctx) <= 255 and verify_internal(pk, bytes((0, len(ctx))) + ctx + message, sig, hash_fn=hash_fn)
