"""SSDF evidence: practice identifiers, evidence records, coverage, attestation."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid ssdf evidence bundle"
STAGES = ("bundle", "practices", "evidence", "attestation", "coverage", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
SCHEMA = "1.0"
PHASES = ("PO", "PS", "PW", "PV")
KINDS = ("artifact", "log", "attestation", "test-report")
HEX_CHARS = frozenset("0123456789abcdef")
MAX_PRACTICES = 12
MAX_EVIDENCE = 16
MAX_REQUIRED = 8
MAX_TEXT = 64
MAX_URI = 128


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hexid(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def _practice(value):
    text = _text(value, 12)
    if text[0:2] not in PHASES:
        raise ValueError(ERROR)
    if text[2] != ".":
        raise ValueError(ERROR)
    head, _, tail = text[3:].partition(".")
    if not head.isdigit() or not tail.isdigit() or not head or not tail:
        raise ValueError(ERROR)
    return text


def _uri(value):
    text = _text(value, MAX_URI)
    if "\\" in text:
        raise ValueError(ERROR)
    segments = text.split("/")
    if segments[0] == "" or any(segment == ".." for segment in segments):
        raise ValueError(ERROR)
    return text


def canonical_bundle(bundle):
    """Serialize an evidence bundle into the bytes the attestation covers."""
    return json.dumps(
        bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def digest_of(bundle):
    """Derive the lowercase hexadecimal digest of a bundle."""
    return hashlib.sha256(canonical_bundle(bundle)).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the vocabulary and the bundle budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "phases": list(PHASES),
        "kinds": list(KINDS),
        "max_practices": MAX_PRACTICES,
        "max_evidence": MAX_EVIDENCE,
        "max_required": MAX_REQUIRED,
        "stages": list(STAGES),
    }


def parse_bundle(bundle):
    """Validate the bundle envelope, the system block and the practice list."""
    if not isinstance(bundle, dict):
        raise ValueError(ERROR)
    if set(bundle) != {"schema_version", "system", "practices", "evidence", "attestation"}:
        raise ValueError(ERROR)
    if bundle["schema_version"] != SCHEMA:
        raise ValueError(ERROR)
    system = bundle["system"]
    if not isinstance(system, dict) or set(system) != {"name", "version"}:
        raise ValueError(ERROR)
    raw = bundle["practices"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_PRACTICES:
        raise ValueError(ERROR)
    practices = []
    for item in raw:
        value = _practice(item)
        if value in practices:
            raise ValueError(ERROR)
        practices.append(value)
    return {
        "state": "bundle",
        "stage": "bundle",
        "stages": list(STAGES[:1]),
        "system": {
            "name": _text(system["name"], MAX_TEXT),
            "version": _text(system["version"], 32),
        },
        "practices": sorted(practices),
        "source": bundle,
        "evidence": [],
        "required": [],
        "policy": DEFAULT_POLICY,
    }


def check_evidence(state):
    """Check evidence identifiers, kinds, digests and validity windows."""
    if state.get("state") != "bundle":
        return state
    raw = state["source"]["evidence"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_EVIDENCE:
        raise ValueError(ERROR)
    records = []
    ident_seen = set()
    for entry in raw:
        if not isinstance(entry, dict):
            raise ValueError(ERROR)
        if set(entry) != {"id", "practice", "kind", "digest", "issued", "expires", "uri", "producer"}:
            raise ValueError(ERROR)
        ident = _text(entry["id"], 16)
        if not ident.startswith("EV-") or not ident[3:].isdigit() or len(ident) != 7:
            raise ValueError(ERROR)
        if ident in ident_seen:
            raise ValueError(ERROR)
        ident_seen.add(ident)
        practice = _practice(entry["practice"])
        if practice not in state["practices"]:
            raise ValueError(ERROR)
        kind = _text(entry["kind"], 16)
        if kind not in KINDS:
            raise ValueError(ERROR)
        issued = _count(entry["issued"], 0, 10**10)
        expires = _count(entry["expires"], 0, 10**10)
        if issued > expires:
            raise ValueError(ERROR)
        records.append(
            {
                "id": ident,
                "practice": practice,
                "kind": kind,
                "digest": _hexid(entry["digest"], 64),
                "issued": issued,
                "expires": expires,
                "uri": _uri(entry["uri"]),
                "producer": _text(entry["producer"], MAX_TEXT),
            }
        )
    out = dict(state)
    out["evidence"] = sorted(records, key=lambda item: item["id"])
    out["state"] = "evidence"
    out["stage"] = "evidence"
    out["stages"] = list(STAGES[:3])
    return out


def check_attestation(state):
    """Check that the attestation covers the evidence array it ships with."""
    if state.get("state") != "evidence":
        return state
    block = state["source"]["attestation"]
    if not isinstance(block, dict) or set(block) != {"signer", "evidence_digest"}:
        raise ValueError(ERROR)
    signer = _text(block["signer"], MAX_TEXT)
    claimed = _hexid(block["evidence_digest"], 64)
    computed = hashlib.sha256(canonical_bundle(state["evidence"])).hexdigest()
    if claimed != computed:
        raise ValueError(ERROR)
    out = dict(state)
    out["attestation"] = {"signer": signer, "evidence_digest": claimed}
    out["state"] = "attested"
    out["stage"] = "attestation"
    out["stages"] = list(STAGES[:4])
    return out


def check_coverage(state, required):
    """Check that every required practice carries at least one record."""
    if state.get("state") != "attested":
        return state
    if not isinstance(required, (tuple, list)) or not 1 <= len(required) <= MAX_REQUIRED:
        raise ValueError(ERROR)
    wanted = []
    for item in required:
        value = _practice(item)
        if value in wanted:
            raise ValueError(ERROR)
        wanted.append(value)
    for practice in wanted:
        if practice not in state["practices"]:
            raise ValueError(ERROR)
    covered_practices = {record["practice"] for record in state["evidence"]}
    for practice in wanted:
        if practice not in covered_practices:
            raise ValueError(ERROR)
    out = dict(state)
    out["required"] = sorted(wanted)
    out["state"] = "covered"
    out["stage"] = "coverage"
    out["stages"] = list(STAGES[:5])
    return out


def judge_policy(state, policy=DEFAULT_POLICY, now=0):
    """Judge record freshness and the independent producer rule."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "covered":
        return state
    for record in state["evidence"]:
        if record["practice"] in state["required"] and now > record["expires"]:
            raise ValueError(ERROR)
    weak = []
    for practice in state["required"]:
        producers = {
            record["producer"]
            for record in state["evidence"]
            if record["practice"] == practice
        }
        if len(producers) < 2:
            weak.append(practice)
    if policy == "strict" and weak:
        raise ValueError(ERROR)
    out = dict(state)
    out["weak"] = sorted(weak)
    out["policy"] = policy
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:6])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "system": "",
        "evidence": [],
        "required": [],
        "weak": [],
    }


def run_assessment(bundle, required, policy=DEFAULT_POLICY, now=0):
    """Walk bundle, practices, evidence, attestation, coverage, policy, verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_bundle(bundle)
    except ValueError:
        return _reject("bundle", "malformed_bundle")
    try:
        evidence = check_evidence(parsed)
    except ValueError:
        return _reject("evidence", "evidence_refused")
    try:
        attested = check_attestation(evidence)
    except ValueError:
        return _reject("attestation", "attestation_refused")
    try:
        covered = check_coverage(attested, required)
    except ValueError:
        return _reject("coverage", "practice_not_covered")
    try:
        judged = judge_policy(covered, policy, now)
    except ValueError:
        return _reject("policy", "policy_denied")
    return {
        "state": "assessed",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "system": judged["system"]["name"],
        "evidence": [record["id"] for record in judged["evidence"]],
        "required": list(judged["required"]),
        "weak": list(judged["weak"]),
        "policy": policy,
    }