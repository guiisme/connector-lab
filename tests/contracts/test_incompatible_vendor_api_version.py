import pytest
from httpx import ASGITransport, AsyncClient

from connector_lab.mock_vendor_api.app import app


@pytest.mark.asyncio
async def test_vendor_api_exposes_incompatible_version_two_contract() -> None:
    transport = ASGITransport(app=app)

    async with AsyncClient(
        transport=transport,
        base_url="http://test",
    ) as client:
        response = await client.get(
            "/detections",
            headers={
                "X-Vendor-API-Key": "connector-lab-vendor-secret",
                "X-Connector-Schema-Version": "2.0",
            },
            params={
                "limit": 1,
            },
        )

    assert response.status_code == 200
    assert response.headers["X-Connector-Schema-Version"] == "2.0"
    assert response.json() == {
        "items": [
            {
                "id": "DET-1001",
                "risk": 85,
            },
        ],
        "continuation": "cursor-2",
    }
