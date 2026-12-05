"""Command line: sig HEX | sig - | path SCENARIO.json."""
import sys
from typing import List

from .findings import Finding, exit_code, format_finding
from .hexsig import HexError, parse_hex
from .verifier import ScenarioError, check_scenarios, load_scenarios
from .wrapper import check_signature

USAGE = "usage: python3 -B -m erc6492_wrap_check (sig HEX | sig - | path SCENARIO.json)"


def _fail(message: str) -> int:
    sys.stderr.write(f"error: {message}\n")
    return 2


def main(argv: List[str]) -> int:
    if len(argv) != 2 or argv[0] not in ("sig", "path"):
        sys.stderr.write(USAGE + "\n")
        return 2
    command, arg = argv
    findings: List[Finding]
    if command == "sig":
        if arg == "-":
            raw = sys.stdin.buffer.read()
            try:
                text = raw.decode("ascii").strip(" \t\r\n")
            except UnicodeDecodeError:
                return _fail("stdin is not ASCII")
        else:
            text = arg
        try:
            sig = parse_hex(text)
        except HexError as exc:
            return _fail(str(exc))
        findings = check_signature(sig)
    else:
        try:
            with open(arg, "rb") as handle:
                data = handle.read()
        except OSError:
            return _fail(f"cannot read {arg}")
        try:
            findings = check_scenarios(load_scenarios(data))
        except ScenarioError as exc:
            return _fail(f"{arg}: {exc}")
    for f in findings:
        sys.stdout.write(format_finding(f) + "\n")
    return exit_code(findings)


def main_cli() -> int:
    return main(sys.argv[1:])
