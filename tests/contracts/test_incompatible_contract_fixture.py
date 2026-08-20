import json
from pathlib import Path
from typing import Any

import pytest
from httpx import (
    AsyncClient,
    MockTransport,
    Request,
    Response,
)
from pydantic import TypeAdapter

from connector_lab.client.errors import (
    ConnectorContractVersionError,
)
from connector_lab.client.vendor_alerts_connector import (
    VendorAlertsConnector,
)
from connector_lab.contracts.version import ContractVersion

FIXTURES_DIRECTORY = Path(__file__).parent / "fixtures"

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


@pytest.mark.asyncio
async def test_incompatible_fixture_is_rejected_at_connector_boundary() -> None:
    fixture = load_fixture(
        "vendor_detections/2.0.json",
    )

    def handle_request(
        request: Request,
    ) -> Response:
        assert request.headers["X-Connector-Schema-Version"] == "1.1"

        return Response(
            status_code=200,
            headers=fixture["response_headers"],
            json=fixture["response_body"],
        )

    transport = MockTransport(
        handle_request,
    )

    async with AsyncClient(
        transport=transport,
    ) as http_client:
        connector = VendorAlertsConnector(
            base_url="https://vendor.example",
            api_key="connector-lab-vendor-secret",
            http_client=http_client,
        )

        with pytest.raises(
            ConnectorContractVersionError,
            match=("mock-vendor returned an incompatible connector contract version"),
        ) as raised:
            await connector.list_detection_page()

    assert raised.value.vendor == "mock-vendor"
    assert raised.value.supported_version == (ContractVersion.parse("1.1"))
    assert raised.value.received_version == (ContractVersion.parse("2.0"))
