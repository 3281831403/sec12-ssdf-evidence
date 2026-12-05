"""Public smoke tests for SSDF evidence assessment."""

from __future__ import annotations

import hashlib
import json

import pytest

from ssdfev import (
    STAGES,
    canonical_bundle,
    check_attestation,
    check_coverage,
    check_evidence,
    digest_of,
    judge_policy,
    parse_bundle,
    profile,
    run_assessment,
)

NOW = 1_700_000_000
SOON = NOW + 10_000
D1 = "a" * 64
D2 = "b" * 64
PRACTICES = ("PO.1.1", "PW.4.1")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def evidence(number=1, practice="PW.4.1", kind="artifact", digest=D1, issued=NOW - 100, expires=SOON, uri="evidence/build.log", producer="ci-a"):
    return {
        "id": "EV-%04d" % number,
        "practice": practice,
        "kind": kind,
        "digest": digest,
        "issued": issued,
        "expires": expires,
        "uri": uri,
        "producer": producer,
    }


def bundle(records=None, practices=PRACTICES, signer="security-team", digest_override=None):
    entries = full_evidence() if records is None else list(records)
    computed = hashlib.sha256(canonical(sorted(entries, key=lambda item: item["id"]))).hexdigest()
    return {
        "schema_version": "1.0",
        "system": {"name": "payments", "version": "3.2.1"},
        "practices": list(practices),
        "evidence": entries,
        "attestation": {"signer": signer, "evidence_digest": digest_override or computed},
    }


def full_evidence():
    return [
        evidence(1, "PO.1.1", "log", D1, producer="ci-a"),
        evidence(2, "PO.1.1", "artifact", D2, producer="ci-b"),
        evidence(3, "PW.4.1", "artifact", D1, producer="ci-a"),
        evidence(4, "PW.4.1", "test-report", D2, producer="ci-c"),
    ]


def assessed(document, required=PRACTICES):
    parsed = parse_bundle(document)
    return judge_policy(check_coverage(check_attestation(check_evidence(parsed)), list(required)), "relaxed", now=NOW)


def test_profile_canonical_bytes_and_envelope():
    front = profile()
    assert front["policy"] == "strict"
    assert front["phases"] == ["PO", "PS", "PW", "PV"]
    assert front["kinds"] == ["artifact", "log", "attestation", "test-report"]
    assert front["stages"] == list(STAGES)
    assert canonical_bundle({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_bundle(bundle())
    assert parsed["state"] == "bundle" and parsed["stages"] == ["bundle"]
    assert parsed["practices"] == ["PO.1.1", "PW.4.1"]
    assert digest_of(bundle()) == hashlib.sha256(canonical_bundle(bundle())).hexdigest()
    with pytest.raises(ValueError):
        profile("loose")


def test_practice_and_system_shape():
    with pytest.raises(ValueError):
        parse_bundle(bundle(practices=["XX.1.1"]))
    with pytest.raises(ValueError):
        parse_bundle(bundle(practices=["PW4.1"]))
    with pytest.raises(ValueError):
        parse_bundle(bundle(practices=["PO.1.1", "PO.1.1"]))
    with pytest.raises(ValueError):
        parse_bundle(bundle(practices=[]))
    with pytest.raises(ValueError):
        parse_bundle(dict(bundle(), schema_version="2.0"))
    with pytest.raises(ValueError):
        parse_bundle(dict(bundle(), system={"name": ""}))
    parsed = parse_bundle(bundle(practices=["PW.4.1"]))
    assert parsed["practices"] == ["PW.4.1"]


def test_evidence_identity_kind_digest_and_window():
    with pytest.raises(ValueError):
        check_evidence(parse_bundle(bundle(records=[evidence(1), evidence(1, "PO.1.1")])))
    with pytest.raises(ValueError):
        check_evidence(parse_bundle(bundle(records=[evidence(1, kind="screenshot")])))
    with pytest.raises(ValueError):
        check_evidence(parse_bundle(bundle(records=[evidence(1, digest=D1.upper())])))
    with pytest.raises(ValueError):
        check_evidence(parse_bundle(bundle(records=[evidence(1, digest=D1[:63])])))
    with pytest.raises(ValueError):
        check_evidence(parse_bundle(bundle(records=[evidence(1, issued=SOON, expires=NOW)])))
    with pytest.raises(ValueError):
        check_evidence(parse_bundle(bundle(records=[evidence(1, practice="PW.9.9")])))
    with pytest.raises(ValueError):
        check_evidence(parse_bundle(bundle(records=[evidence(1, uri="../secret.log")])))
    with pytest.raises(ValueError):
        check_evidence(parse_bundle(bundle(records=[evidence(1, uri="/var/log/build.log")])))

    parsed = check_evidence(parse_bundle(bundle()))
    assert parsed["state"] == "evidence" and parsed["stages"] == list(STAGES[:3])
    assert [item["id"] for item in parsed["evidence"]] == ["EV-0001", "EV-0002", "EV-0003", "EV-0004"]


def test_attestation_covers_the_evidence_array():
    attested = check_attestation(check_evidence(parse_bundle(bundle())))
    assert attested["state"] == "attested" and attested["stages"] == list(STAGES[:4])
    assert attested["attestation"]["signer"] == "security-team"

    tampered = bundle(digest_override="f" * 64)
    with pytest.raises(ValueError):
        check_attestation(check_evidence(parse_bundle(tampered)))

    missing = bundle()
    del missing["attestation"]["evidence_digest"]
    with pytest.raises(ValueError):
        check_attestation(check_evidence(parse_bundle(missing)))

    reordered = bundle(records=list(reversed(full_evidence())))
    assert check_attestation(check_evidence(parse_bundle(reordered)))["state"] == "attested"


def test_coverage_and_policy_rules():
    covered = check_coverage(
        check_attestation(check_evidence(parse_bundle(bundle()))), list(PRACTICES)
    )
    assert covered["state"] == "covered" and covered["stages"] == list(STAGES[:5])
    assert covered["required"] == ["PO.1.1", "PW.4.1"]

    missing_record = bundle(records=[evidence(1, "PO.1.1", producer="ci-a")], practices=["PO.1.1", "PW.4.1"])
    with pytest.raises(ValueError):
        check_coverage(
            check_attestation(check_evidence(parse_bundle(missing_record))), list(PRACTICES)
        )

    with pytest.raises(ValueError):
        check_coverage(
            check_attestation(check_evidence(parse_bundle(bundle()))), ["PV.1.1"]
        )

    weak = bundle(records=[evidence(1, "PO.1.1", producer="ci-a"), evidence(2, "PW.4.1", producer="ci-b")])
    strict = check_coverage(check_attestation(check_evidence(parse_bundle(weak))), list(PRACTICES))
    with pytest.raises(ValueError):
        judge_policy(strict, "strict", now=NOW)
    relaxed = judge_policy(strict, "relaxed", now=NOW)
    assert relaxed["weak"] == ["PO.1.1", "PW.4.1"]

    out = run_assessment(bundle(), list(PRACTICES), "strict", now=NOW)
    assert out["state"] == "assessed" and out["stages"] == list(STAGES)
    assert out["system"] == "payments"
    assert out["evidence"] == ["EV-0001", "EV-0002", "EV-0003", "EV-0004"]
    assert out["weak"] == []

    assert run_assessment(bundle(), list(PRACTICES), "relaxed", now=SOON)["state"] == "assessed"
    stale = run_assessment(bundle(), list(PRACTICES), "relaxed", now=SOON + 1)
    assert stale["state"] == "rejected" and stale["stage"] == "policy"