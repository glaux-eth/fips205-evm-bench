"""OpenSSL signing and verification for public ACVP fixture keys."""

import os
import subprocess
from tempfile import TemporaryDirectory

from corpus_io import ROOT

# DER key encodings for id-slh-dsa-sha2-128s with absent parameters.
PRIVATE_PREFIX = bytes.fromhex("3052020100300b06096086480165030403140440")
PUBLIC_PREFIX = bytes.fromhex("3030300b0609608648016503040314032100")


def openssl(*args):
    return subprocess.run([os.environ.get("OPENSSL", "openssl"), *args], capture_output=True, check=False)


def available():
    try:
        result = openssl("list", "-signature-algorithms")
    except FileNotFoundError:
        return False
    return result.returncode == 0 and b"SLH-DSA-SHA2-128s" in result.stdout


class OpenSSLOracle:
    def __init__(self, path):
        self.key = path / "fixture.der"
        self.message = path / "message.bin"
        self.signature = path / "signature.bin"

    def run(self, mode, message, ctx, internal, *args):
        self.message.write_bytes(message)
        options = ["-pkeyopt", "message-encoding:0"] if internal else []
        if ctx:
            options += ["-pkeyopt", f"hexcontext-string:{ctx.hex()}"]
        result = openssl(
            "pkeyutl", mode, "-rawin", "-keyform", "DER", "-inkey", str(self.key),
            "-in", str(self.message), *options, *args,
        )
        if not message and not internal and b"Could not allocate 0 bytes" in result.stderr:
            # OpenSSL 3.5's CLI rejects zero-length files. Supply the Pure encoding explicitly.
            return self.run(mode, bytes((0, len(ctx))) + ctx, b"", True, *args)
        if result.returncode and (mode == "-sign" or b"Signature Verification Failure" not in result.stdout):
            raise RuntimeError(result.stderr.decode(errors="replace").strip() or f"OpenSSL failed: {mode}")
        return result

    def keygen(self, seed):
        """Derive a key pair from the 48-byte FIPS 205 seed SK.seed || SK.prf || PK.seed."""
        result = openssl(
            "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-pkeyopt", f"hexseed:{seed.hex()}", "-outform", "DER",
        )
        der = result.stdout
        if result.returncode or len(der) != len(PRIVATE_PREFIX) + 64 or not der.startswith(PRIVATE_PREFIX):
            raise RuntimeError(result.stderr.decode(errors="replace").strip() or "OpenSSL failed: genpkey")
        sk = der[len(PRIVATE_PREFIX):]
        if sk[:48] != seed:
            raise RuntimeError("OpenSSL key does not encode the requested seed")
        return sk[32:], sk

    def sign(self, sk, message, ctx=b"", *, internal=False):
        self.key.write_bytes(PRIVATE_PREFIX + sk)
        result = self.run("-sign", message, ctx, internal, "-pkeyopt", "deterministic:1")
        return result.stdout

    def verify(self, pk, message, sig, ctx=b"", *, internal=False):
        if len(pk) != 32 or len(sig) != 7856 or len(ctx) > 255:
            return False
        self.key.write_bytes(PUBLIC_PREFIX + pk)
        self.signature.write_bytes(sig)
        result = self.run("-verify", message, ctx, internal, "-pubin", "-sigfile", str(self.signature))
        return result.returncode == 0


def scratch_directory():
    cache = ROOT / "cache"
    cache.mkdir(exist_ok=True)
    return TemporaryDirectory(prefix="slh-fixture-", dir=cache)
