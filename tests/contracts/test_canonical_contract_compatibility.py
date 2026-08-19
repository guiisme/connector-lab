import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter

from connector_lab.client.models import AlertPage
from connector_lab.client.vendor_alerts_models import (
    VendorDetectionPage,
)
from connector_lab.normalization.mock_cyber_adapter import (
    MockCyberAlertNormalizationAdapter,
)
from connector_lab.normalization.vendor_detection_adapter import (
    VendorDetectionNormalizationAdapter,
)

FIXTURES_DIRECTORY = Path(__file__).parent / "fixtures"

FIXTURE_ADAPTER = TypeAdapter(
    dict[str, Any],
)


def load_response_body(
    relative_path: str,
) -> dict[str, Any]:
    fixture_path = FIXTURES_DIRECTORY / relative_path
    raw_fixture: object = json.loads(
        fixture_path.read_text(
            encoding="utf-8",
        ),
    )
    fixture = FIXTURE_ADAPTER.validate_python(
        raw_fixture,
    )

    return FIXTURE_ADAPTER.validate_python(
        fixture["response_body"],
    )


def test_mock_cyber_supported_contract_produces_expected_canonical_alert() -> None:
    response_body = load_response_body(
        "mock_cyber_alerts/1.0.json",
    )
    page = AlertPage.model_validate(
        response_body,
    )
    adapter = MockCyberAlertNormalizationAdapter(
        source_id="tenant-001",
    )

    normalized = adapter.normalize(
        page.items[0],
    )

    assert normalized.model_dump(mode="json") == {
        "alert_id": "connector-lab:tenant-001:alert-001",
        "external_reference": "alert-001",
        "title": "Suspicious PowerShell execution",
        "description": "Vendor alert status: open.",
        "severity": "high",
        "detected_at": "2026-07-31T18:00:00Z",
        "source": {
            "vendor": "connector-lab",
            "product": "Mock Cyber API",
            "source_id": "tenant-001",
        },
        "evidence": [],
        "resources": [],
    }


@pytest.mark.parametrize(
    "relative_path",
    [
        "vendor_detections/1.0.json",
        "vendor_detections/1.1.json",
    ],
)
def test_supported_vendor_contract_produces_stable_canonical_alert(
    relative_path: str,
) -> None:
    response_body = load_response_body(
        relative_path,
    )
    page = VendorDetectionPage.model_validate(
        response_body,
    )
    adapter = VendorDetectionNormalizationAdapter()

    normalized = adapter.normalize(
        page.records[0],
    )

    assert normalized.model_dump(mode="json") == {
        "alert_id": "mock-vendor:vendor-tenant-001:DET-1001",
        "external_reference": "DET-1001",
        "title": "Suspicious sign-in pattern",
        "description": ("Multiple unusual authentication attempts detected."),
        "severity": "critical",
        "detected_at": "2026-08-03T10:00:00Z",
        "source": {
            "vendor": "mock-vendor",
            "product": "Mock Vendor Detection API",
            "source_id": "vendor-tenant-001",
        },
        "evidence": [
            {
                "evidence_type": "ip_address",
                "value": "192.0.2.10",
            },
        ],
        "resources": [
            {
                "resource_type": "host",
                "resource_id": "asset-001",
                "display_name": "application-server-01",
            },
        ],
    }
