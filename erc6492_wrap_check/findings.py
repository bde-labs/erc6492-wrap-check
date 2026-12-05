"""The Finding record and its one-line text form."""
from typing import List, NamedTuple


class Finding(NamedTuple):
    id: str
    rule: str
    severity: str
    message: str


def format_finding(f: Finding) -> str:
    return f"{f.id} {f.rule} {f.severity}: {f.message}"


def exit_code(findings: List[Finding]) -> int:
    return 1 if any(f.severity == "error" for f in findings) else 0
