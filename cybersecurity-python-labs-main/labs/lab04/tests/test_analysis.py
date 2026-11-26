"""Unit tests for NVD payload validation and variant 2 analysis."""

import copy
import math
from typing import Any

import pytest

from labs.lab04 import analysis

CVE_ID = "CVE-2099-10001"
VARIANT = 2


@pytest.mark.parametrize(
    ("score", "complexity", "expected_decision"),
    [
        (7.9, "LOW", "other"),
        (8.0, "LOW", "review"),
        (8.1, "LOW", "review"),
        (9.8, "HIGH", "other"),
        (0.0, "LOW", "other"),
        (10.0, "LOW", "review"),
    ],
)
def test_variant2_threshold_and_feature_decisions(
    sample_payload: dict[str, Any],
    score: float,
    complexity: str,
    expected_decision: str,
) -> None:
    metric = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    metric["cvssData"]["baseScore"] = score
    metric["cvssData"]["attackComplexity"] = complexity

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == expected_decision
    assert report["score"] == score
    assert report["observed"] == complexity
    assert report["rule"] == {
        "threshold": 8.0,
        "field": "attackComplexity",
        "expected": "LOW",
    }


def test_not_found_returns_null_data_fields() -> None:
    payload = {"vulnerabilities": []}
    record = analysis.extract_record(payload, CVE_ID)
    assert record is None

    report = analysis.build_report(record, CVE_ID, VARIANT)
    assert report == {
        "cve_id": CVE_ID,
        "variant": VARIANT,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": 8.0,
            "field": "attackComplexity",
            "expected": "LOW",
        },
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_skips_metrics_analysis(sample_payload: dict[str, Any]) -> None:
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["vulnStatus"] = "Rejected"
    cve["metrics"] = "invalid-metrics-ignored-for-rejected"

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None
    assert report["cvss_version"] is None
    assert report["score_source"] is None
    assert report["vector"] is None


def test_missing_vuln_status_gives_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    cve = sample_payload["vulnerabilities"][0]["cve"]
    del cve["vulnStatus"]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize("missing_part", ["metrics", "cvssMetricV31", "empty_list"])
def test_missing_cvss_v31_gives_insufficient_data(
    sample_payload: dict[str, Any],
    missing_part: str,
) -> None:
    cve = sample_payload["vulnerabilities"][0]["cve"]
    if missing_part == "metrics":
        del cve["metrics"]
    elif missing_part == "cvssMetricV31":
        del cve["metrics"]["cvssMetricV31"]
    else:
        cve["metrics"]["cvssMetricV31"] = []

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "insufficient_data"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_variant_field_gives_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][
        0
    ]["cvssData"]
    del cvss_data["attackComplexity"]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


def test_primary_metric_has_priority_over_preceding_secondary(
    sample_payload: dict[str, Any],
) -> None:
    primary = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    secondary = copy.deepcopy(primary)
    secondary["type"] = "Secondary"
    secondary["source"] = "secondary@example.org"
    secondary["cvssData"]["baseScore"] = 4.0
    secondary["cvssData"]["attackComplexity"] = "HIGH"

    second_primary = copy.deepcopy(primary)
    second_primary["source"] = "other-primary@example.org"
    second_primary["cvssData"]["baseScore"] = 5.0

    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        secondary,
        primary,
        second_primary,
    ]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["score"] == 9.8
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "LOW"
    assert report["decision"] == "review"


def test_without_primary_first_metric_is_selected(
    sample_payload: dict[str, Any],
) -> None:
    first = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    first["type"] = "Secondary"
    first["source"] = "first@example.org"
    first["cvssData"]["baseScore"] = 6.5
    first["cvssData"]["attackComplexity"] = "HIGH"

    second = copy.deepcopy(first)
    second["source"] = "second@example.org"
    second["cvssData"]["baseScore"] = 9.0
    second["cvssData"]["attackComplexity"] = "LOW"

    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        first,
        second,
    ]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["score"] == 6.5
    assert report["score_source"] == "first@example.org"
    assert report["observed"] == "HIGH"
    assert report["decision"] == "other"


@pytest.mark.parametrize("bad_complexity", [None, "MEDIUM", "low", 123, True])
def test_invalid_variant_field_raises_value_error(
    sample_payload: dict[str, Any],
    bad_complexity: Any,
) -> None:
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][
        0
    ]["cvssData"]
    cvss_data["attackComplexity"] = bad_complexity

    record = analysis.extract_record(sample_payload, CVE_ID)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, VARIANT)


@pytest.mark.parametrize(
    "bad_score",
    [True, False, "9.8", None, math.nan, math.inf, -math.inf, -0.1, 10.1],
)
def test_invalid_base_score_raises_value_error(
    sample_payload: dict[str, Any],
    bad_score: Any,
) -> None:
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][
        0
    ]["cvssData"]
    cvss_data["baseScore"] = bad_score

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


def test_invalid_structure_cases_raise_value_error(
    sample_payload: dict[str, Any],
) -> None:
    with pytest.raises(ValueError):
        analysis.extract_record([], CVE_ID)

    wrong_id = copy.deepcopy(sample_payload)
    wrong_id["vulnerabilities"][0]["cve"]["id"] = "CVE-2099-99999"
    with pytest.raises(ValueError):
        analysis.extract_record(wrong_id, CVE_ID)

    null_metrics = copy.deepcopy(sample_payload)
    null_metrics["vulnerabilities"][0]["cve"]["metrics"] = None
    with pytest.raises(ValueError):
        analysis.extract_record(null_metrics, CVE_ID)

    bad_version = copy.deepcopy(sample_payload)
    bad_version["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"][
        "version"
    ] = "3.0"
    with pytest.raises(ValueError):
        analysis.extract_record(bad_version, CVE_ID)


def test_extract_record_does_not_mutate_payload(
    sample_payload: dict[str, Any],
) -> None:
    snapshot = copy.deepcopy(sample_payload)
    record = analysis.extract_record(sample_payload, CVE_ID)
    analysis.build_report(record, CVE_ID, VARIANT)
    assert sample_payload == snapshot
