"""Detect and decode the ERC-6492 wrapper: abi.encode(address, bytes, bytes) + 32-byte suffix."""
from typing import List

from .findings import Finding

MARKER = bytes.fromhex("64926492" * 8)
MIN_WRAPPED = 128


def _word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def _padded(data: bytes) -> bytes:
    return _word(len(data)) + data + b"\x00" * ((-len(data)) % 32)


def encode_body(factory: bytes, calldata: bytes, inner: bytes) -> bytes:
    """Canonical abi.encode(address, bytes, bytes); factory is 20 bytes."""
    head1 = 96
    head2 = 96 + 32 + len(calldata) + ((-len(calldata)) % 32)
    return (b"\x00" * 12 + factory + _word(head1) + _word(head2)
            + _padded(calldata) + _padded(inner))


def wrap(factory: bytes, calldata: bytes, inner: bytes) -> bytes:
    return encode_body(factory, calldata, inner) + MARKER


def check_signature(sig: bytes) -> List[Finding]:
    n = len(sig)
    out: List[Finding] = []
    if n < 32:
        out.append(Finding("sig", "shorter-than-suffix", "error",
                           f"signature is {n} bytes; the reference verifier reverts "
                           "for any signature shorter than 32 bytes"))
        return out
    if sig[-32:] == MARKER:
        if n < MIN_WRAPPED:
            out.append(Finding("sig", "wrapper-too-short", "error",
                               f"signature ends in the ERC-6492 suffix but is {n} bytes; "
                               "abi.decode needs a 96-byte head before the suffix"))
            return out
        return _decode(sig[:-32])
    if n == 65:
        v = sig[64]
        if v not in (27, 28):
            out.append(Finding("sig", "ecrecover-v", "warning",
                               f"65-byte signature with v {v}; the reference verifier reverts "
                               "for this v when the signer has no code"))
        else:
            out.append(Finding("sig", "plain-65", "info",
                               f"65-byte signature with v {v}; ERC-1271 judges it if the "
                               "signer has code, else ecrecover"))
        return out
    out.append(Finding("sig", "opaque-1271", "info",
                       f"{n}-byte signature, not wrapped; only an ERC-1271 call can judge it"))
    return out


def _decode(body: bytes) -> List[Finding]:
    n = len(body)
    out: List[Finding] = []
    if any(body[0:12]):
        out.append(Finding("sig", "address-dirty", "error",
                           "factory word has non-zero upper 12 bytes; abi.decode reverts"))
    fields = []
    for name, start in (("calldata", 32), ("inner signature", 64)):
        off = int.from_bytes(body[start:start + 32], "big")
        if off + 32 > n:
            out.append(Finding("sig", "decode-out-of-range", "error",
                               f"{name} offset {off} points outside the {n}-byte body"))
            continue
        length = int.from_bytes(body[off:off + 32], "big")
        if off + 32 + length > n:
            out.append(Finding("sig", "decode-out-of-range", "error",
                               f"{name} length {length} at offset {off} runs past "
                               f"the {n}-byte body"))
            continue
        fields.append(body[off + 32:off + 32 + length])
    if out:
        return out
    factory = body[12:32]
    calldata, inner = fields[0], fields[1]
    canonical = encode_body(factory, calldata, inner)
    if canonical != body:
        out.append(Finding("sig", "non-canonical", "warning",
                           f"the {n}-byte body is not the canonical abi.encode of its fields "
                           f"({len(canonical)} bytes)"))
    selector = "0x" + calldata[:4].hex() if len(calldata) >= 4 else "none"
    out.append(Finding("sig", "wrapped", "info",
                       f"factory 0x{factory.hex()}, calldata {len(calldata)} bytes, "
                       f"selector {selector}, inner signature {len(inner)} bytes"))
    return out
