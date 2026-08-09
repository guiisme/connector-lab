import pytest
from httpx import ASGITransport, AsyncClient

from connector_lab.mock_vendor_api.app import app

SCHEMA_VERSION_HEADER = "X-Connector-Schema-Version"
AUTH_HEADERS = {
    "X-Vendor-API-Key": "connector-lab-vendor-secret",
}


@pytest.mark.parametrize(
    (
        "requested_version",
        "expected_version",
        "expects_rule_name",
    ),
    [
        (None, "1.0", False),
        ("1.0", "1.0", False),
        ("1.1", "1.1", True),
    ],
)
@pytest.mark.asyncio
async def test_vendor_api_negotiates_additive_schema_version(
    requested_version: str | None,
    expected_version: str,
    expects_rule_name: bool,
) -> None:
    headers = dict(AUTH_HEADERS)

    if requested_version is not None:
        headers[SCHEMA_VERSION_HEADER] = requested_version

    transport = ASGITransport(app=app)

    async with AsyncClient(
        transport=transport,
        base_url="http://test",
    ) as client:
        response = await client.get(
            "/detections",
            headers=headers,
            params={
                "limit": 1,
            },
        )

    assert response.status_code == 200
    assert response.headers[SCHEMA_VERSION_HEADER] == expected_version

    detection = response.json()["records"][0]

    assert ("rule_name" in detection) is expects_rule_name

    if expects_rule_name:
        assert detection["rule_name"] == "Impossible travel sign-in"
