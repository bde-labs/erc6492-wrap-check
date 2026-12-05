"""Closed test list for erc6492-wrap-check. Tests read committed files or use stdin; they write no files."""
import contextlib
import io
import os
import sys
import unittest
from typing import List, Tuple

from erc6492_wrap_check.cli import main
from erc6492_wrap_check.findings import Finding
from erc6492_wrap_check.verifier import ScenarioError, expected_result, load_scenarios
from erc6492_wrap_check.wrapper import MARKER, check_signature, encode_body, wrap

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")
FACTORY = bytes([0x11]) * 20
INNER = bytes([0x22]) * 65
CALLDATA = bytes.fromhex("deadbeef")


def read_sample(name: str) -> bytes:
    with open(os.path.join(SAMPLES, name), "rb") as handle:
        return handle.read()


def run(argv: List[str], stdin: bytes = b"") -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    old_stdin = sys.stdin
    sys.stdin = io.TextIOWrapper(io.BytesIO(stdin), encoding="ascii")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
    finally:
        sys.stdin = old_stdin
    return code, out.getvalue(), err.getvalue()


def word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def rules(sig: bytes) -> List[Tuple[str, str]]:
    return [(f.rule, f.severity) for f in check_signature(sig)]


class ByteVectors(unittest.TestCase):
    def test_marker(self) -> None:
        self.assertEqual(len(MARKER), 32)
        self.assertEqual(MARKER.hex(), "6492" * 16)
        self.assertNotIn(MARKER[-1], (27, 28))

    def test_vector_deadbeef(self) -> None:
        body = encode_body(FACTORY, CALLDATA, INNER)
        self.assertEqual(len(body), 288)
        self.assertEqual(body[32:64], word(96))
        self.assertEqual(body[64:96], word(160))
        self.assertEqual(len(wrap(FACTORY, CALLDATA, INNER)), 320)

    def test_vector_empty_calldata(self) -> None:
        body = encode_body(FACTORY, b"", INNER)
        self.assertEqual(len(body), 256)
        self.assertEqual(body[64:96], word(128))
        self.assertEqual(len(wrap(FACTORY, b"", INNER)), 288)

    def test_vector_all_empty(self) -> None:
        self.assertEqual(len(encode_body(bytes(20), b"", b"")), 160)
        self.assertEqual(len(wrap(bytes(20), b"", b"")), 192)


class Signatures(unittest.TestCase):
    def test_wrapped_deadbeef(self) -> None:
        self.assertEqual(check_signature(wrap(FACTORY, CALLDATA, INNER)), [Finding(
            "sig", "wrapped", "info",
            "factory 0x1111111111111111111111111111111111111111, calldata 4 bytes, "
            "selector 0xdeadbeef, inner signature 65 bytes")])

    def test_wrapped_empty_calldata(self) -> None:
        self.assertEqual(check_signature(wrap(FACTORY, b"", INNER))[0].message,
                         "factory 0x1111111111111111111111111111111111111111, calldata 0 bytes, "
                         "selector none, inner signature 65 bytes")

    def test_wrapped_all_empty(self) -> None:
        self.assertEqual(check_signature(wrap(bytes(20), b"", b""))[0].message,
                         "factory 0x0000000000000000000000000000000000000000, calldata 0 bytes, "
                         "selector none, inner signature 0 bytes")

    def test_wrapped_three_byte_calldata_has_no_selector(self) -> None:
        self.assertIn("calldata 3 bytes, selector none,",
                      check_signature(wrap(FACTORY, b"\xde\xad\xbe", INNER))[0].message)

    def test_wrapper_too_short_127(self) -> None:
        self.assertEqual(check_signature(bytes(95) + MARKER), [Finding(
            "sig", "wrapper-too-short", "error",
            "signature ends in the ERC-6492 suffix but is 127 bytes; "
            "abi.decode needs a 96-byte head before the suffix")])

    def test_wrapper_too_short_32(self) -> None:
        self.assertEqual(rules(MARKER), [("wrapper-too-short", "error")])

    def test_zero_head_128_decodes(self) -> None:
        self.assertEqual(rules(bytes(96) + MARKER),
                         [("non-canonical", "warning"), ("wrapped", "info")])

    def test_191_zero_bytes_decode_non_canonical(self) -> None:
        self.assertEqual(check_signature(bytes(159) + MARKER), [
            Finding("sig", "non-canonical", "warning",
                    "the 159-byte body is not the canonical abi.encode of its fields "
                    "(160 bytes)"),
            Finding("sig", "wrapped", "info",
                    "factory 0x0000000000000000000000000000000000000000, calldata 0 bytes, "
                    "selector none, inner signature 0 bytes")])

    def test_191_bytes_out_of_range(self) -> None:
        body = bytes(12) + FACTORY + word(96) + word(160) + word(0) + bytes(31)
        self.assertEqual(check_signature(body + MARKER), [Finding(
            "sig", "decode-out-of-range", "error",
            "inner signature offset 160 points outside the 159-byte body")])

    def test_shorter_than_suffix(self) -> None:
        self.assertEqual(check_signature(bytes(31)), [Finding(
            "sig", "shorter-than-suffix", "error",
            "signature is 31 bytes; the reference verifier reverts "
            "for any signature shorter than 32 bytes")])
        self.assertEqual(rules(b""), [("shorter-than-suffix", "error")])

    def test_plain_65_v27_and_v28(self) -> None:
        self.assertEqual(check_signature(bytes(64) + b"\x1b"), [Finding(
            "sig", "plain-65", "info",
            "65-byte signature with v 27; ERC-1271 judges it if the signer has code, "
            "else ecrecover")])
        self.assertEqual(rules(bytes(64) + b"\x1c"), [("plain-65", "info")])

    def test_ecrecover_v(self) -> None:
        self.assertEqual(check_signature(bytes(65)), [Finding(
            "sig", "ecrecover-v", "warning",
            "65-byte signature with v 0; the reference verifier reverts "
            "for this v when the signer has no code")])
        self.assertEqual(rules(bytes(64) + b"\x01"), [("ecrecover-v", "warning")])

    def test_opaque_1271(self) -> None:
        self.assertEqual(check_signature(bytes(64)), [Finding(
            "sig", "opaque-1271", "info",
            "64-byte signature, not wrapped; only an ERC-1271 call can judge it")])
        self.assertEqual(rules(bytes(66)), [("opaque-1271", "info")])
        self.assertEqual(rules(bytes(32)), [("opaque-1271", "info")])

    def test_address_dirty(self) -> None:
        body = bytearray(encode_body(FACTORY, CALLDATA, INNER))
        body[0] = 1
        self.assertEqual(check_signature(bytes(body) + MARKER), [Finding(
            "sig", "address-dirty", "error",
            "factory word has non-zero upper 12 bytes; abi.decode reverts")])

    def test_calldata_offset_out_of_range(self) -> None:
        body = bytes(12) + FACTORY + word(4096) + word(128) + word(0) + word(0)
        self.assertEqual(check_signature(body + MARKER), [Finding(
            "sig", "decode-out-of-range", "error",
            "calldata offset 4096 points outside the 160-byte body")])

    def test_inner_length_out_of_range(self) -> None:
        body = bytes(12) + FACTORY + word(96) + word(128) + word(0) + word(999)
        self.assertEqual(check_signature(body + MARKER), [Finding(
            "sig", "decode-out-of-range", "error",
            "inner signature length 999 at offset 128 runs past the 160-byte body")])

    def test_dirty_and_out_of_range_together(self) -> None:
        body = b"\x01" + bytes(11) + FACTORY + word(96) + word(4096) + word(0) + word(0)
        self.assertEqual(rules(body + MARKER),
                         [("address-dirty", "error"), ("decode-out-of-range", "error")])

    def test_non_canonical_shared_offset(self) -> None:
        body = bytes(12) + FACTORY + word(96) + word(96) + word(0)
        self.assertEqual(check_signature(body + MARKER), [
            Finding("sig", "non-canonical", "warning",
                    "the 128-byte body is not the canonical abi.encode of its fields "
                    "(160 bytes)"),
            Finding("sig", "wrapped", "info",
                    "factory 0x1111111111111111111111111111111111111111, calldata 0 bytes, "
                    "selector none, inner signature 0 bytes")])

    def test_non_canonical_padding(self) -> None:
        body = bytearray(encode_body(FACTORY, CALLDATA, INNER))
        body[96 + 32 + 4] = 0xFF
        self.assertEqual(rules(bytes(body) + MARKER),
                         [("non-canonical", "warning"), ("wrapped", "info")])

    def test_non_canonical_trailing_bytes(self) -> None:
        body = encode_body(FACTORY, CALLDATA, INNER) + bytes(32)
        self.assertEqual(check_signature(body + MARKER)[0].message,
                         "the 320-byte body is not the canonical abi.encode of its fields "
                         "(288 bytes)")


class SigCli(unittest.TestCase):
    def test_sample_stdin(self) -> None:
        code, out, err = run(["sig", "-"], read_sample("wrapped.hex"))
        self.assertEqual((code, out, err), (0, read_sample("wrapped.expected").decode(), ""))

    def test_upper_case_hex_argument(self) -> None:
        text = read_sample("wrapped.hex").decode().strip()
        code, out, _ = run(["sig", "0x" + text[2:].upper()])
        self.assertEqual((code, out), (0, read_sample("wrapped.expected").decode()))

    def test_error_exit_1(self) -> None:
        code, out, _ = run(["sig", "0x" + (bytes(95) + MARKER).hex()])
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("sig wrapper-too-short error: "))

    def test_warning_exit_0(self) -> None:
        self.assertEqual(run(["sig", "0x" + bytes(65).hex()])[0], 0)

    def test_empty_signature(self) -> None:
        code, out, _ = run(["sig", "0x"])
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("sig shorter-than-suffix error: signature is 0 bytes;"))

    def test_bad_hex_exit_2(self) -> None:
        for arg in ("1b", "0X1b", "0x1", "0x1g", "0x 1b", "0x1b ", " 0x1b"):
            with self.subTest(arg=arg):
                code, out, err = run(["sig", arg])
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("error: "))

    def test_stdin_strips_outer_whitespace_only(self) -> None:
        self.assertEqual(run(["sig", "-"], b"  0x" + b"00" * 65 + b"\r\n")[0], 0)
        self.assertEqual(run(["sig", "-"], b"0x00 00\n")[0], 2)

    def test_stdin_not_ascii_exit_2(self) -> None:
        code, out, err = run(["sig", "-"], b"0x\xff")
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("error: "))


VECTORS = [
    ("nocode-wrapped-magic", "true"),
    ("nocode-wrapped-other", "false"),
    ("nocode-wrapped-deploy-fails", "revert:DeployFailed"),
    ("nocode-wrapped-1271-reverts", "revert:ERC1271Revert"),
    ("code-wrapped-first-magic", "true"),
    ("code-wrapped-retry-magic", "true"),
    ("code-wrapped-retry-deploy-fails", "revert:DeployFailed"),
    ("code-wrapped-other-other", "false"),
    ("code-plain-other", "false"),
    ("code-plain-revert", "revert:ERC1271Revert"),
    ("nocode-plain-v27-match", "true"),
    ("nocode-plain-v0", "revert:v"),
    ("nocode-plain-len64", "revert:length"),
    ("wrapped-decode-fails", "revert:decode"),
    ("short-signature", "revert:short"),
    ("nocode-plain-v28-nomatch", "false"),
    ("code-plain-revert-then-magic", "true"),
    ("code-wrapped-revert-revert", "revert:ERC1271Revert"),
]

GOOD = (b'{"id": "a", "code": false, "wrapped": false, "decode": "ok", "factory_call": "ok", '
        b'"erc1271": ["magic"], "ecrecover_matches": true, "sig_length": 65, "v": 27, '
        b'"claim": "true"}')


class Model(unittest.TestCase):
    def test_every_vector(self) -> None:
        scenarios = load_scenarios(read_sample("vectors.json"))
        self.assertEqual([(s.id, expected_result(s)) for s in scenarios], VECTORS)

    def test_vectors_sample(self) -> None:
        code, out, err = run(["path", os.path.join(SAMPLES, "vectors.json")])
        self.assertEqual((code, out, err), (0, read_sample("vectors.expected").decode(), ""))

    def test_wrong_claims_sample(self) -> None:
        code, out, err = run(["path", os.path.join(SAMPLES, "wrong-claims.json")])
        self.assertEqual((code, out, err), (1, read_sample("wrong-claims.expected").decode(), ""))
        self.assertEqual(out.count(" claim-mismatch error: "), len(VECTORS))

    def test_good_scenario_loads(self) -> None:
        self.assertEqual(expected_result(load_scenarios(b"[" + GOOD + b"]")[0]), "true")

    def test_invalid_scenarios(self) -> None:
        bad = [
            b"{}", b"[]", b"[1]", b"not json", b"[" + GOOD + b"]\xff",
            b"[" + GOOD + b"," + GOOD + b"]",
            b"[" + GOOD.replace(b'"v": 27, ', b"") + b"]",
            b"[" + GOOD.replace(b'"v": 27', b'"v": 27, "extra": 1') + b"]",
            b"[" + GOOD.replace(b'"v": 27', b'"v": 27, "v": 28') + b"]",
            b"[" + GOOD.replace(b'"code": false', b'"code": 0') + b"]",
            b"[" + GOOD.replace(b'"v": 27', b'"v": true') + b"]",
            b"[" + GOOD.replace(b'"v": 27', b'"v": 256') + b"]",
            b"[" + GOOD.replace(b'"v": 27', b'"v": 27.0') + b"]",
            b"[" + GOOD.replace(b'"sig_length": 65', b'"sig_length": -1') + b"]",
            b"[" + GOOD.replace(b'"sig_length": 65', b'"sig_length": NaN') + b"]",
            b"[" + GOOD.replace(b'"sig_length": 65', b'"sig_length": ' + b"9" * 5000) + b"]",
            b"[" + GOOD.replace(b'"erc1271": ["magic"]', b'"erc1271": []') + b"]",
            b"[" + GOOD.replace(b'"erc1271": ["magic"]',
                                b'"erc1271": ["magic", "magic", "magic"]') + b"]",
            b"[" + GOOD.replace(b'"erc1271": ["magic"]', b'"erc1271": ["MAGIC"]') + b"]",
            b"[" + GOOD.replace(b'"decode": "ok"', b'"decode": "yes"') + b"]",
            b"[" + GOOD.replace(b'"factory_call": "ok"', b'"factory_call": "fail"') + b"]",
            b"[" + GOOD.replace(b'"claim": "true"', b'"claim": "revert"') + b"]",
            b"[" + GOOD.replace(b'"id": "a"', b'"id": "A"') + b"]",
            b"[" + GOOD.replace(b'"wrapped": false', b'"wrapped": true')
            .replace(b'"sig_length": 65', b'"sig_length": 31') + b"]",
            b"[" + GOOD.replace(b'"wrapped": false', b'"wrapped": true')
            .replace(b'"sig_length": 65', b'"sig_length": 127') + b"]",
        ]
        for data in bad:
            with self.subTest(data=data[:60]):
                with self.assertRaises(ScenarioError):
                    load_scenarios(data)

    def test_unreadable_file_exit_2(self) -> None:
        code, out, err = run(["path", os.path.join(SAMPLES, "no-such-file.json")])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("error: "))

    def test_usage_exit_2(self) -> None:
        for argv in ([], ["sig"], ["path"], ["check", "x"], ["sig", "0x", "--json"]):
            with self.subTest(argv=argv):
                code, out, err = run(argv)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("usage: "))


if __name__ == "__main__":
    unittest.main()
