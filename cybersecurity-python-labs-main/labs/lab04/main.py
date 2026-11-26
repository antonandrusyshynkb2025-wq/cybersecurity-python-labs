"""Command-line interface for NVD CVE lookup and variant-based triage."""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def load_response(path: str | Path) -> Any:
    """Read and decode a UTF-8 JSON file containing an NVD response."""
    raw_text = Path(path).read_text(encoding="utf-8")
    return json.loads(raw_text)


def _validate_variant(variant: Any) -> int:
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or not (1 <= variant <= 15)
    ):
        raise ValueError("VARIANT_NUMBER must be an integer from 1 to 15.")
    return variant


def _parse_cve_id(value: str) -> str:
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "CVE identifier must match CVE-[0-9]{4}-[0-9]{4,}."
        )
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect a CVE record from NVD or a local JSON file."
    )
    parser.add_argument(
        "--cve",
        required=True,
        type=_parse_cve_id,
        help="Target CVE identifier (e.g. CVE-2021-44228).",
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Optional path to a local UTF-8 NVD JSON response.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning an integer exit code."""
    try:
        variant = _validate_variant(VARIANT_NUMBER)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    args = _build_parser().parse_args(argv)

    if args.input is not None:
        try:
            payload = load_response(args.input)
        except (OSError, UnicodeDecodeError):
            print("Failed to read local JSON file.", file=sys.stderr)
            return 1
        except json.JSONDecodeError:
            print("Local input file contains invalid JSON.", file=sys.stderr)
            return 1
    else:
        try:
            payload = api_client.fetch_response(args.cve)
        except requests.exceptions.Timeout:
            print("Request to NVD API timed out.", file=sys.stderr)
            return 1
        except requests.exceptions.ConnectionError:
            print("Network connection error while contacting NVD API.", file=sys.stderr)
            return 1
        except requests.exceptions.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else None
            if status is not None:
                print(
                    f"NVD API returned HTTP error status {status}.",
                    file=sys.stderr,
                )
            else:
                print("NVD API returned an HTTP error.", file=sys.stderr)
            return 1
        except api_client.UnexpectedStatusError as exc:
            print(
                f"NVD API returned unexpected status {exc.status_code}.",
                file=sys.stderr,
            )
            return 1
        except requests.exceptions.JSONDecodeError:
            print("NVD API returned invalid JSON.", file=sys.stderr)
            return 1
        except requests.exceptions.RequestException:
            print("Network request to NVD API failed.", file=sys.stderr)
            return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as exc:
        print(f"Data validation error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
