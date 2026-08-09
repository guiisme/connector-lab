import pytest
from httpx import ASGITransport, AsyncClient

from connector_lab.client.vendor_alerts_connector import (
    VendorAlertsConnector,
)
from connector_lab.mock_vendor_api.app import app
from connector_lab.normalization.vendor_detection_adapter import (
    VendorDetectionNormalizationAdapter,
)


@pytest.mark.asyncio
async def test_additive_vendor_contract_remains_canonically_compatible() -> None:
    transport = ASGITransport(app=app)

    async with AsyncClient(
        transport=transport,
        base_url="http://mock-vendor",
    ) as http_client:
        connector = VendorAlertsConnector(
            base_url="http://mock-vendor",
            api_key="connector-lab-vendor-secret",
            http_client=http_client,
            page_size=1,
        )

        detections = await connector.list_all_detections()

    assert [detection.rule_name for detection in detections] == [
        "Impossible travel sign-in",
        "Suspicious domain communication",
    ]

    adapter = VendorDetectionNormalizationAdapter()
    normalized_alerts = tuple(adapter.normalize(detection) for detection in detections)

    assert [alert.external_reference for alert in normalized_alerts] == [
        "DET-1001",
        "DET-1002",
    ]
    assert all("rule_name" not in alert.model_dump() for alert in normalized_alerts)
