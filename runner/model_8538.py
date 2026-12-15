"""Raw EIP-8538 SHA2-128s transport and Circle Arc Zero6 call model."""

from corpus_io import load_pins
from oracle import PK_BYTES, SIG_BYTES, verify_pure


def verify_raw(data):
    message_offset = PK_BYTES + SIG_BYTES
    if len(data) < message_offset:
        return 0
    return int(verify_pure(data[:PK_BYTES], b"", data[message_offset:], data[PK_BYTES:message_offset]))


def arc_tariff(message_length):
    if message_length < 0:
        raise ValueError("negative message length")
    tariff = load_pins()["arc"]
    return tariff["base_gas"] + tariff["gas_per_message_word"] * ((message_length + 31) // 32)


def arc_supported(pk, ctx, sig):
    return not ctx and len(pk) == PK_BYTES and len(sig) == SIG_BYTES


def verify_arc(pk, ctx, message, sig):
    supported = arc_supported(pk, ctx, sig)
    return supported, supported and verify_pure(pk, b"", message, sig)


def verify_draft(pk, ctx, message, sig):
    # The tuple adapter protects field boundaries before constructing raw calldata.
    if ctx or len(pk) != PK_BYTES or len(sig) != SIG_BYTES:
        return False, False
    return True, bool(verify_raw(pk + sig + message))
