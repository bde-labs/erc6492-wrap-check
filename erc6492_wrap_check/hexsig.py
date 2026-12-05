"""Read a signature given as 0x hex text."""
import string


class HexError(ValueError):
    pass


_HEX = frozenset(string.hexdigits)


def parse_hex(text: str) -> bytes:
    if not text.startswith("0x"):
        raise HexError("signature must start with 0x")
    digits = text[2:]
    for ch in digits:
        if ch not in _HEX:
            raise HexError("signature has a non-hex character")
    if len(digits) % 2 != 0:
        raise HexError("signature has an odd number of hex digits")
    return bytes.fromhex(digits)
