import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, TypeAdapter

from connector_lab.client.models import (
    AlertPage,
    AlertSeverity,
    AlertStatus,
)
from connector_lab.client.vendor_alerts_models import (
    VendorDetectionPage,
    VendorEntityCategory,
    VendorObservableKind,
)
from connector_lab.contracts.catalog import (
    SUPPORTED_CONNECTOR_CONTRACT_CATALOG,
)
from connector_lab.contracts.metadata import (
    ConnectorContractMetadata,
)

FIXTURES_DIRECTORY = Path(__file__).parent / "fixtures"

SUPPORTED_FIXTURE_CASES = [
    (
        "mock_cyber_alerts/1.0.json",
        AlertPage,
        {
            "items",
            "page",
            "page_size",
            "total",
            "has_next",
        },
        "items",
        {
            "id",
            "title",
            "severity",
            "status",
            "detected_at",
        },
    ),
    (
        "vendor_detections/1.0.json",
        VendorDetectionPage,
        {
            "records",
            "next_cursor",
        },
        "records",
        {
            "detection_key",
            "event_name",
            "details",
            "risk_score",
            "event_time",
            "tenant_ref",
            "observables",
            "affected_entity",
        },
    ),
    (
        "vendor_detections/1.1.json",
        VendorDetectionPage,
        {
            "records",
            "next_cursor",
        },
        "records",
        {
            "detection_key",
            "event_name",
            "details",
            "rule_name",
            "risk_score",
            "event_time",
            "tenant_ref",
            "observables",
            "affected_entity",
        },
    ),
]

ALL_FIXTURE_PATHS = [
    "mock_cyber_alerts/1.0.json",
    "vendor_detections/1.0.json",
    "vendor_detections/1.1.json",
    "vendor_detections/2.0.json",
]
FIXTURE_ADAPTER = TypeAdapter(
    dict[str, Any],
)


def load_fixture(
    relative_path: str,
) -> dict[str, Any]:
    fixture_path = FIXTURES_DIRECTORY / relative_path
    raw_fixture: object = json.loads(
        fixture_path.read_text(
            encoding="utf-8",
        ),
    )

    return FIXTURE_ADAPTER.validate_python(
        raw_fixture,
    )


def test_contract_fixture_inventory_is_deterministic() -> None:
    actual_paths = sorted(
        path.relative_to(FIXTURES_DIRECTORY).as_posix()
        for path in FIXTURES_DIRECTORY.rglob("*.json")
    )

    assert actual_paths == ALL_FIXTURE_PATHS


@pytest.mark.parametrize(
    "relative_path",
    [case[0] for case in SUPPORTED_FIXTURE_CASES],
)
def test_supported_fixture_metadata_matches_catalog(
    relative_path: str,
) -> None:
    fixture = load_fixture(relative_path)
    metadata = ConnectorContractMetadata.model_validate(
        fixture["metadata"],
    )

    assert metadata in (SUPPORTED_CONNECTOR_CONTRACT_CATALOG.entries)


@pytest.mark.parametrize(
    (
        "relative_path",
        "model_type",
        "expected_response_fields",
        "records_field",
        "expected_record_fields",
    ),
    SUPPORTED_FIXTURE_CASES,
)
def test_supported_fixture_preserves_response_contract(
    relative_path: str,
    model_type: type[BaseModel],
    expected_response_fields: set[str],
    records_field: str,
    expected_record_fields: set[str],
) -> None:
    fixture = load_fixture(relative_path)
    response_body = fixture["response_body"]

    assert set(response_body) == expected_response_fields

    records = response_body[records_field]

    assert len(records) == 1
    assert set(records[0]) == expected_record_fields

    if records_field == "records":
        assert set(records[0]["observables"][0]) == {
            "kind",
            "indicator",
        }
        assert set(records[0]["affected_entity"]) == {
            "category",
            "key",
            "label",
        }

    model_type.model_validate(response_body)


def test_contract_enum_values_remain_stable() -> None:
    assert {item.value for item in AlertSeverity} == {
        "low",
        "medium",
        "high",
        "critical",
    }
    assert {item.value for item in AlertStatus} == {
        "open",
        "closed",
    }
    assert {item.value for item in VendorObservableKind} == {
        "ip",
        "domain",
        "host",
        "user",
    }
    assert {item.value for item in VendorEntityCategory} == {
        "workload",
        "identity",
        "cloud_object",
    }


def test_incompatible_fixture_is_not_in_supported_catalog() -> None:
    fixture = load_fixture(
        "vendor_detections/2.0.json",
    )
    metadata = ConnectorContractMetadata.model_validate(
        fixture["metadata"],
    )

    assert metadata not in (SUPPORTED_CONNECTOR_CONTRACT_CATALOG.entries)
    assert set(fixture["response_body"]) == {
        "items",
        "continuation",
    }


@pytest.mark.parametrize(
    "relative_path",
    ALL_FIXTURE_PATHS,
)
def test_contract_fixture_contains_no_credentials(
    relative_path: str,
) -> None:
    serialized_fixture = json.dumps(
        load_fixture(relative_path),
        sort_keys=True,
    ).lower()

    for forbidden_value in (
        "api_key",
        "authorization",
        "password",
        "secret",
        "bearer",
    ):
        assert forbidden_value not in serialized_fixture
