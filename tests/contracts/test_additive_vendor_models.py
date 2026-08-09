import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel, ValidationError

from connector_lab.client.vendor_alerts_models import (
    VendorDetection as ClientVendorDetection,
)
from connector_lab.mock_vendor_api.app import app
from connector_lab.mock_vendor_api.models import (
    VendorDetection as ApiVendorDetection,
)

VENDOR_MODEL_TYPES = (
    ApiVendorDetection,
    ClientVendorDetection,
)


def detection_payload() -> dict[str, object]:
    return {
        "detection_key": "DET-1001",
        "event_name": "Suspicious sign-in pattern",
        "details": "Unusual authentication attempts.",
        "risk_score": 85,
        "event_time": "2026-08-09T12:00:00Z",
        "tenant_ref": "vendor-tenant-001",
        "observables": [],
        "affected_entity": {
            "category": "workload",
            "key": "asset-001",
            "label": "application-server-01",
        },
    }


@pytest.mark.parametrize(
    "model_type",
    VENDOR_MODEL_TYPES,
)
def test_vendor_models_accept_legacy_payload(
    model_type: type[BaseModel],
) -> None:
    detection = model_type.model_validate(
        detection_payload(),
    )

    assert detection.model_dump()["rule_name"] is None


@pytest.mark.parametrize(
    "model_type",
    VENDOR_MODEL_TYPES,
)
def test_vendor_models_accept_additive_rule_name(
    model_type: type[BaseModel],
) -> None:
    payload = detection_payload()
    payload["rule_name"] = "Suspicious authentication behavior"

    detection = model_type.model_validate(payload)

    assert detection.model_dump()["rule_name"] == ("Suspicious authentication behavior")


@pytest.mark.parametrize(
    "model_type",
    VENDOR_MODEL_TYPES,
)
def test_vendor_models_reject_blank_rule_name(
    model_type: type[BaseModel],
) -> None:
    payload = detection_payload()
    payload["rule_name"] = ""

    with pytest.raises(ValidationError):
        model_type.model_validate(payload)


@pytest.mark.parametrize(
    "model_type",
    VENDOR_MODEL_TYPES,
)
def test_vendor_models_continue_rejecting_unknown_fields(
    model_type: type[BaseModel],
) -> None:
    payload = detection_payload()
    payload["undeclared_vendor_field"] = "unexpected"

    with pytest.raises(
        ValidationError,
        match="Extra inputs are not permitted",
    ):
        model_type.model_validate(payload)


@pytest.mark.asyncio
async def test_legacy_api_omits_absent_additive_field() -> None:
    transport = ASGITransport(app=app)

    async with AsyncClient(
        transport=transport,
        base_url="http://test",
    ) as client:
        response = await client.get(
            "/detections",
            headers={
                "X-Vendor-API-Key": ("connector-lab-vendor-secret"),
            },
        )

    assert response.status_code == 200
    assert "rule_name" not in (response.json()["records"][0])
