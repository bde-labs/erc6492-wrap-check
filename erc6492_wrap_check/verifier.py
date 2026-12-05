"""Scenario files and a model of the ERC's reference isValidSigImpl."""
import json
import re
from typing import Any, Dict, List, NamedTuple, Tuple

from .findings import Finding

KEYS = ("id", "code", "wrapped", "decode", "factory_call", "erc1271",
        "ecrecover_matches", "sig_length", "v", "claim")
RESULTS = ("true", "false", "revert:short", "revert:decode", "revert:DeployFailed",
           "revert:ERC1271Revert", "revert:length", "revert:v")
_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,39}\Z")


class ScenarioError(ValueError):
    pass


class Scenario(NamedTuple):
    id: str
    code: bool
    wrapped: bool
    decode: str
    factory_call: str
    erc1271: Tuple[str, ...]
    ecrecover_matches: bool
    sig_length: int
    v: int
    claim: str


def _pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ScenarioError(f"duplicate key {json.dumps(key)}")
        out[key] = value
    return out


def _constant(name: str) -> Any:
    raise ScenarioError(f"number {name} is not allowed")


def _int(text: str) -> int:
    if len(text.lstrip("-")) > 20:
        raise ScenarioError("integer has more than 20 digits")
    return int(text)


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def load_scenarios(data: bytes) -> List[Scenario]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ScenarioError("file is not valid UTF-8")
    try:
        doc = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant,
                         parse_int=_int)
    except json.JSONDecodeError:
        raise ScenarioError("file is not valid JSON")
    except RecursionError:
        raise ScenarioError("JSON is nested too deeply")
    if not isinstance(doc, list) or not 1 <= len(doc) <= 1000:
        raise ScenarioError("top level must be a JSON array of 1 to 1000 scenarios")
    seen = set()
    out: List[Scenario] = []
    for index, item in enumerate(doc):
        s = _scenario(item, index)
        if s.id in seen:
            raise ScenarioError(f"scenario {index}: duplicate id {s.id}")
        seen.add(s.id)
        out.append(s)
    return out


def _scenario(item: Any, index: int) -> Scenario:
    where = f"scenario {index}"
    if not isinstance(item, dict):
        raise ScenarioError(f"{where}: not a JSON object")
    if set(item) != set(KEYS):
        raise ScenarioError(f"{where}: keys must be exactly {', '.join(KEYS)}")
    sid = item["id"]
    if not isinstance(sid, str) or not _ID.match(sid):
        raise ScenarioError(f"{where}: bad id")
    for key in ("code", "wrapped", "ecrecover_matches"):
        if not isinstance(item[key], bool):
            raise ScenarioError(f"{where}: {key} must be true or false")
    if item["decode"] not in ("ok", "fail"):
        raise ScenarioError(f"{where}: decode must be ok or fail")
    if item["factory_call"] not in ("ok", "revert"):
        raise ScenarioError(f"{where}: factory_call must be ok or revert")
    attempts = item["erc1271"]
    if (not isinstance(attempts, list) or not 1 <= len(attempts) <= 2
            or any(a not in ("magic", "other", "revert") for a in attempts)):
        raise ScenarioError(f"{where}: erc1271 must list 1 or 2 of magic, other, revert")
    n = item["sig_length"]
    if not _is_int(n) or not 0 <= n <= 1000000:
        raise ScenarioError(f"{where}: sig_length must be an integer from 0 to 1000000")
    v = item["v"]
    if not _is_int(v) or not 0 <= v <= 255:
        raise ScenarioError(f"{where}: v must be an integer from 0 to 255")
    if item["claim"] not in RESULTS:
        raise ScenarioError(f"{where}: unknown claim")
    if item["wrapped"] and n < 32:
        raise ScenarioError(f"{where}: a wrapped signature is at least 32 bytes")
    if item["wrapped"] and item["decode"] == "ok" and n < 128:
        raise ScenarioError(f"{where}: a wrapped signature that decodes is at least 128 bytes")
    return Scenario(sid, item["code"], item["wrapped"], item["decode"], item["factory_call"],
                    tuple(attempts), item["ecrecover_matches"], n, v, item["claim"])


def expected_result(s: Scenario) -> str:
    if s.sig_length < 32:
        return "revert:short"
    return _impl(s, False, 0)


def _impl(s: Scenario, try_prepare: bool, attempt: int) -> str:
    if s.wrapped:
        if s.decode == "fail":
            return "revert:decode"
        if not s.code or try_prepare:
            if s.factory_call == "revert":
                return "revert:DeployFailed"
    if s.wrapped or s.code:
        answer = s.erc1271[min(attempt, len(s.erc1271) - 1)]
        if answer == "magic":
            return "true"
        if not try_prepare and s.code:
            return _impl(s, True, attempt + 1)
        return "false" if answer == "other" else "revert:ERC1271Revert"
    if s.sig_length != 65:
        return "revert:length"
    if s.v not in (27, 28):
        return "revert:v"
    return "true" if s.ecrecover_matches else "false"


def check_scenarios(scenarios: List[Scenario]) -> List[Finding]:
    out: List[Finding] = []
    for s in scenarios:
        want = expected_result(s)
        if s.claim == want:
            out.append(Finding(s.id, "claim-ok", "info", f"expected {want}, claim {s.claim}"))
        else:
            out.append(Finding(s.id, "claim-mismatch", "error",
                               f"expected {want}, claim {s.claim}"))
    return out
