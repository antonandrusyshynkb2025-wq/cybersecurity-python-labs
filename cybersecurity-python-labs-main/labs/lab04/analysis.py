"""Validation of NVD CVE 2.0 payloads and variant rule evaluation."""

import math
from dataclasses import dataclass
from typing import Any, TypeGuard


@dataclass(frozen=True, slots=True)
class VariantRule:
    """Selection rule parameters for a single lab variant."""

    threshold: float
    field: str
    expected: str


@dataclass(frozen=True, slots=True)
class ExtractedRecord:
    """Normalized internal representation of an NVD CVE record.

    Attributes:
        cve_id: Requested CVE identifier matching ``cve.id``.
        description: First non-empty English description, or ``None``.
        vuln_status: Non-empty ``vulnStatus`` string, or ``None`` if absent.
        cvss_version: Selected CVSS ``version`` (``"3.1"``), or ``None``.
        score: Selected CVSS ``baseScore`` (0..10), or ``None``.
        score_source: Selected metric ``source``, or ``None``.
        vector: Selected CVSS ``vectorString``, or ``None``.
        cvss_data: Shallow copy of the selected ``cvssData`` mapping, or ``None``.
    """

    cve_id: str
    description: str | None
    vuln_status: str | None
    cvss_version: str | None = None
    score: int | float | None = None
    score_source: str | None = None
    vector: str | None = None
    cvss_data: dict[str, Any] | None = None


ALLOWED_CVSS_FIELD_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

VARIANT_RULES: dict[int, VariantRule] = {
    1: VariantRule(7.0, "attackVector", "NETWORK"),
    2: VariantRule(8.0, "attackComplexity", "LOW"),
    3: VariantRule(7.0, "privilegesRequired", "NONE"),
    4: VariantRule(8.0, "userInteraction", "NONE"),
    5: VariantRule(7.0, "confidentialityImpact", "HIGH"),
    6: VariantRule(7.0, "integrityImpact", "HIGH"),
    7: VariantRule(7.0, "availabilityImpact", "HIGH"),
    8: VariantRule(9.0, "scope", "CHANGED"),
    9: VariantRule(5.0, "attackVector", "LOCAL"),
    10: VariantRule(6.0, "privilegesRequired", "LOW"),
    11: VariantRule(6.0, "userInteraction", "REQUIRED"),
    12: VariantRule(6.0, "confidentialityImpact", "LOW"),
    13: VariantRule(6.0, "integrityImpact", "LOW"),
    14: VariantRule(6.0, "availabilityImpact", "LOW"),
    15: VariantRule(8.0, "attackComplexity", "HIGH"),
}


def _is_json_object(value: Any) -> TypeGuard[dict[str, Any]]:
    return isinstance(value, dict)


def _is_json_list(value: Any) -> TypeGuard[list[Any]]:
    return isinstance(value, list)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Field '{field_name}' must be a non-empty string.")
    return value


def _is_valid_score(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and 0.0 <= float(value) <= 10.0


def _extract_description(cve: dict[str, Any]) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not _is_json_list(descriptions):
        raise ValueError("Field 'descriptions' must be a list.")

    english_description: str | None = None
    for item in descriptions:
        if not _is_json_object(item):
            raise ValueError("Each item in 'descriptions' must be an object.")
        if "lang" not in item or not isinstance(item["lang"], str):
            raise ValueError("Description 'lang' must be a string.")
        if "value" not in item or not isinstance(item["value"], str):
            raise ValueError("Description 'value' must be a string.")
        if (
            english_description is None
            and item["lang"] == "en"
            and item["value"].strip()
        ):
            english_description = item["value"]
    return english_description


def _select_cvss_v31_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not _is_json_object(metrics):
        raise ValueError("Field 'metrics' must be an object.")
    if "cvssMetricV31" not in metrics:
        return None
    metric_list = metrics["cvssMetricV31"]
    if not _is_json_list(metric_list):
        raise ValueError("Field 'cvssMetricV31' must be a list.")
    if not metric_list:
        return None

    for item in metric_list:
        if not _is_json_object(item):
            raise ValueError("Each item in 'cvssMetricV31' must be an object.")

    for item in metric_list:
        if item.get("type") == "Primary":
            return item
    return metric_list[0]


def extract_record(payload: Any, cve_id: str) -> ExtractedRecord | None:
    """Validate NVD payload and return an ExtractedRecord or None if not found."""
    _require_non_empty_str(cve_id, "cve_id")
    if not _is_json_object(payload):
        raise ValueError("Response payload must be a JSON object.")
    if "vulnerabilities" not in payload or not _is_json_list(
        payload["vulnerabilities"]
    ):
        raise ValueError("Payload must contain a 'vulnerabilities' list.")

    vulnerabilities = payload["vulnerabilities"]
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError("Expected at most one item in 'vulnerabilities'.")

    entry = vulnerabilities[0]
    if not _is_json_object(entry):
        raise ValueError("Vulnerability item must be an object.")
    if "cve" not in entry or not _is_json_object(entry["cve"]):
        raise ValueError("Vulnerability item must contain a 'cve' object.")

    cve = entry["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("Returned 'cve.id' does not match requested CVE ID.")

    vuln_status: str | None = None
    if "vulnStatus" in cve:
        vuln_status = _require_non_empty_str(cve["vulnStatus"], "vulnStatus")

    description = _extract_description(cve)

    if vuln_status is None or vuln_status == "Rejected":
        return ExtractedRecord(
            cve_id=cve_id,
            description=description,
            vuln_status=vuln_status,
        )

    selected = _select_cvss_v31_metric(cve)
    if selected is None:
        return ExtractedRecord(
            cve_id=cve_id,
            description=description,
            vuln_status=vuln_status,
        )

    if "cvssData" not in selected or not _is_json_object(selected["cvssData"]):
        raise ValueError("Selected CVSS v3.1 entry must contain a 'cvssData' object.")

    cvss_data = selected["cvssData"]
    if "baseScore" not in cvss_data or not _is_valid_score(cvss_data["baseScore"]):
        raise ValueError("CVSS 'baseScore' must be a finite number from 0 to 10.")

    cvss_version: str | None = None
    if "version" in cvss_data:
        ver = _require_non_empty_str(cvss_data["version"], "cvssData.version")
        if ver != "3.1":
            raise ValueError("CVSS 'version' must equal '3.1'.")
        cvss_version = ver

    vector: str | None = None
    if "vectorString" in cvss_data:
        vector = _require_non_empty_str(
            cvss_data["vectorString"], "cvssData.vectorString"
        )

    score_source: str | None = None
    if "source" in selected:
        score_source = _require_non_empty_str(selected["source"], "source")

    return ExtractedRecord(
        cve_id=cve_id,
        description=description,
        vuln_status=vuln_status,
        cvss_version=cvss_version,
        score=cvss_data["baseScore"],
        score_source=score_source,
        vector=vector,
        cvss_data=dict(cvss_data),
    )


def build_report(
    record: ExtractedRecord | None,
    cve_id: str,
    variant: int,
) -> dict[str, Any]:
    """Apply the variant rule to an ExtractedRecord and build the JSON report."""
    _require_non_empty_str(cve_id, "cve_id")
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise ValueError("Variant must be an integer from 1 to 15.")
    rule = VARIANT_RULES[variant]

    rule_dict = {
        "threshold": rule.threshold,
        "field": rule.field,
        "expected": rule.expected,
    }

    if record is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": None,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule_dict,
            "observed": None,
            "decision": "not_found",
        }

    if not isinstance(record, ExtractedRecord) or record.cve_id != cve_id:
        raise ValueError("Invalid record for requested CVE ID.")

    if record.vuln_status == "Rejected":
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": record.description,
            "vuln_status": record.vuln_status,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule_dict,
            "observed": None,
            "decision": "rejected",
        }

    if (
        record.vuln_status is None
        or record.cvss_data is None
        or record.score is None
        or rule.field not in record.cvss_data
    ):
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": record.description,
            "vuln_status": record.vuln_status,
            "cvss_version": record.cvss_version,
            "score": record.score,
            "score_source": record.score_source,
            "vector": record.vector,
            "rule": rule_dict,
            "observed": None,
            "decision": "insufficient_data",
        }

    observed = record.cvss_data[rule.field]
    allowed_values = ALLOWED_CVSS_FIELD_VALUES[rule.field]
    if not isinstance(observed, str) or observed not in allowed_values:
        raise ValueError(f"Invalid value for CVSS field '{rule.field}'.")

    decision = (
        "review"
        if record.score >= rule.threshold and observed == rule.expected
        else "other"
    )

    return {
        "cve_id": cve_id,
        "variant": variant,
        "description": record.description,
        "vuln_status": record.vuln_status,
        "cvss_version": record.cvss_version,
        "score": record.score,
        "score_source": record.score_source,
        "vector": record.vector,
        "rule": rule_dict,
        "observed": observed,
        "decision": decision,
    }
