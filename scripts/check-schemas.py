#!/usr/bin/env python3
"""Validate the shared contracts with real validators.

`cargo test` checks the shape the Rust projections produce. This script checks
the documents themselves: the JSON Schema is a valid schema, the checked-in
example validates against it, and both OpenAPI documents are valid 3.x.

Run through `just schema-check` (which keeps a venv under `.local/`) or install
`scripts/requirements-ci.txt` in CI.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_SCHEMA = ROOT / "schemas" / "evidence-event.v1.json"
EVIDENCE_EXAMPLE = ROOT / "schemas" / "evidence-event.v1.example.jsonl"
OPENAPI_DOCUMENTS = (
    ROOT / "schemas" / "job-api.v1.yaml",
    ROOT / "docs" / "openapi.yaml",
)


def fail(message: str) -> None:
    print(f"schema check failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_dependencies():
    try:
        import yaml
        from jsonschema import Draft202012Validator
        from openapi_spec_validator import validate
    except ImportError:
        fail(
            "missing validator dependencies; run "
            "`pip install -r scripts/requirements-ci.txt`"
        )

    return yaml, Draft202012Validator, validate


def check_json_schema(Draft202012Validator) -> int:
    try:
        schema = json.loads(EVIDENCE_SCHEMA.read_text())
    except json.JSONDecodeError as error:
        fail(f"{EVIDENCE_SCHEMA}: {error}")

    try:
        Draft202012Validator.check_schema(schema)
    except Exception as error:  # jsonschema.SchemaError
        fail(f"{EVIDENCE_SCHEMA}: not a valid JSON Schema: {error}")

    validator = Draft202012Validator(schema)
    events = 0

    for line_number, line in enumerate(EVIDENCE_EXAMPLE.read_text().splitlines(), 1):
        if not line.strip():
            continue

        try:
            event = json.loads(line)
        except json.JSONDecodeError as error:
            fail(f"{EVIDENCE_EXAMPLE}:{line_number}: {error}")

        errors = sorted(
            validator.iter_errors(event), key=lambda error: list(error.absolute_path)
        )
        for error in errors:
            location = "$"
            for part in error.absolute_path:
                location += f"[{part}]" if isinstance(part, int) else f".{part}"
            fail(f"{EVIDENCE_EXAMPLE}:{line_number}: {location}: {error.message}")

        events += 1

    if events == 0:
        fail(f"{EVIDENCE_EXAMPLE}: no events to validate")

    return events


def check_openapi(yaml, validate) -> None:
    for document in OPENAPI_DOCUMENTS:
        try:
            specification = yaml.safe_load(document.read_text())
        except yaml.YAMLError as error:
            fail(f"{document}: {error}")

        version = str(specification.get("openapi", ""))
        if not version.startswith("3."):
            fail(f"{document}: expected OpenAPI 3.x, found `{version or 'none'}`")

        try:
            validate(specification)
        except Exception as error:  # openapi-spec-validator raises several types
            fail(f"{document}: {error}")


def main() -> None:
    yaml, Draft202012Validator, validate = load_dependencies()
    events = check_json_schema(Draft202012Validator)
    check_openapi(yaml, validate)
    print(
        "schemas ok: evidence JSON Schema, "
        f"{events} example event(s), and {len(OPENAPI_DOCUMENTS)} OpenAPI documents"
    )


if __name__ == "__main__":
    main()
