from datetime import UTC, datetime

import pytest
from httpx import (
    AsyncClient,
    ConnectError,
    MockTransport,
    ReadTimeout,
    Request,
    Response,
)

from connector_lab.client.errors import (
    ConnectorAuthenticationError,
    ConnectorConnectionError,
    ConnectorContractVersionError,
    ConnectorMalformedResponseError,
    ConnectorPaginationError,
    ConnectorTimeoutError,
)
from connector_lab.client.vendor_alerts_connector import (
    VendorAlertsConnector,
)
from connector_lab.client.vendor_alerts_models import (
    VendorEntityCategory,
    VendorObservableKind,
)
from connector_lab.contracts.version import ContractVersion


@pytest.mark.asyncio
async def test_list_detection_page_sends_typed_vendor_request() -> None:
    def handle_request(request: Request) -> Response:
        assert request.method == "GET"
        assert str(request.url) == ("https://vendor.example/detections?limit=1")
        assert request.headers["X-Vendor-API-Key"] == ("connector-lab-vendor-secret")
        assert request.headers["X-Connector-Schema-Version"] == "1.1"

        return Response(
            status_code=200,
            json={
                "records": [
                    {
                        "detection_key": "DET-1001",
                        "event_name": ("Suspicious sign-in pattern"),
                        "details": (
                            "Multiple unusual authentication attempts detected."
                        ),
                        "rule_name": "Impossible travel sign-in",
                        "risk_score": 85,
                        "event_time": ("2026-08-03T10:00:00Z"),
                        "tenant_ref": "vendor-tenant-001",
                        "observables": [
                            {
                                "kind": "ip",
                                "indicator": "192.0.2.10",
                            },
                        ],
                        "affected_entity": {
                            "category": "workload",
                            "key": "asset-001",
                            "label": "application-server-01",
                        },
                    },
                ],
                "next_cursor": "cursor-2",
            },
        )

    transport = MockTransport(handle_request)

    async with AsyncClient(transport=transport) as http_client:
        connector = VendorAlertsConnector(
            base_url="https://vendor.example/",
            api_key="connector-lab-vendor-secret",
            http_client=http_client,
            page_size=1,
        )

        page = await connector.list_detection_page()

    assert len(page.records) == 1

    detection = page.records[0]
    assert detection.rule_name == "Impossible travel sign-in"
    assert detection.detection_key == "DET-1001"
    assert detection.risk_score == 85
    assert detection.event_time == datetime(
        2026,
        8,
        3,
        10,
        0,
        tzinfo=UTC,
    )
    assert detection.observables[0].kind is (VendorObservableKind.IP)
    assert detection.affected_entity.category is (VendorEntityCategory.WORKLOAD)
    assert page.next_cursor == "cursor-2"


@pytest.mark.asyncio
async def test_list_all_detections_traverses_cursor_pages() -> None:
    requested_urls: list[str] = []

    def handle_request(request: Request) -> Response:
        requested_urls.append(str(request.url))

        if request.url.params.get("cursor") is None:
            return Response(
                status_code=200,
                json={
                    "records": [
                        {
                            "detection_key": "DET-1001",
                            "event_name": "Suspicious sign-in pattern",
                            "details": (
                                "Multiple unusual authentication attempts detected."
                            ),
                            "risk_score": 85,
                            "event_time": "2026-08-03T10:00:00Z",
                            "tenant_ref": "vendor-tenant-001",
                            "observables": [
                                {
                                    "kind": "ip",
                                    "indicator": "192.0.2.10",
                                },
                            ],
                            "affected_entity": {
                                "category": "workload",
                                "key": "asset-001",
                                "label": "application-server-01",
                            },
                        },
                    ],
                    "next_cursor": "cursor-2",
                },
            )

        assert request.url.params["cursor"] == "cursor-2"

        return Response(
            status_code=200,
            json={
                "records": [
                    {
                        "detection_key": "DET-1002",
                        "event_name": "Unexpected domain communication",
                        "details": (
                            "A protected workload contacted an unusual domain."
                        ),
                        "risk_score": 45,
                        "event_time": "2026-08-03T10:05:00Z",
                        "tenant_ref": "vendor-tenant-001",
                        "observables": [
                            {
                                "kind": "domain",
                                "indicator": "example.test",
                            },
                        ],
                        "affected_entity": {
                            "category": "cloud_object",
                            "key": "cloud-object-002",
                            "label": "analytics-workload",
                        },
                    },
                ],
                "next_cursor": None,
            },
        )

    transport = MockTransport(handle_request)

    async with AsyncClient(transport=transport) as http_client:
        connector = VendorAlertsConnector(
            base_url="https://vendor.example",
            api_key="connector-lab-vendor-secret",
            http_client=http_client,
            page_size=1,
        )

        detections = await connector.list_all_detections()

    assert requested_urls == [
        "https://vendor.example/detections?limit=1",
        "https://vendor.example/detections?limit=1&cursor=cursor-2",
    ]
    assert [detection.detection_key for detection in detections] == [
        "DET-1001",
        "DET-1002",
    ]
    assert detections[1].observables[0].kind is (VendorObservableKind.DOMAIN)
    assert detections[1].affected_entity.category is (VendorEntityCategory.CLOUD_OBJECT)


@pytest.mark.parametrize(
    (
        "failure_kind",
        "expected_error",
        "expected_message",
    ),
    [
        (
            "authentication",
            ConnectorAuthenticationError,
            "Vendor alerts authentication failed",
        ),
        (
            "connection",
            ConnectorConnectionError,
            "Vendor alerts endpoint is unavailable",
        ),
        (
            "timeout",
            ConnectorTimeoutError,
            "Vendor alerts request timed out",
        ),
    ],
)
@pytest.mark.asyncio
async def test_list_detection_page_maps_request_failure(
    failure_kind: str,
    expected_error: type[Exception],
    expected_message: str,
) -> None:
    def handle_failure(request: Request) -> Response:
        if failure_kind == "authentication":
            return Response(
                status_code=401,
                json={
                    "detail": "Invalid vendor API key",
                },
            )

        if failure_kind == "connection":
            raise ConnectError(
                "Vendor endpoint unavailable",
                request=request,
            )

        raise ReadTimeout(
            "Vendor request timed out",
            request=request,
        )

    transport = MockTransport(handle_failure)

    async with AsyncClient(transport=transport) as http_client:
        connector = VendorAlertsConnector(
            base_url="https://vendor.example",
            api_key="invalid-vendor-key",
            http_client=http_client,
        )

        with pytest.raises(
            expected_error,
            match=expected_message,
        ):
            await connector.list_detection_page()


@pytest.mark.parametrize(
    "malformed_response_kind",
    [
        "invalid_json",
        "invalid_schema",
    ],
)
@pytest.mark.asyncio
async def test_list_detection_page_maps_malformed_response(
    malformed_response_kind: str,
) -> None:
    def handle_malformed_response(
        request: Request,
    ) -> Response:
        if malformed_response_kind == "invalid_json":
            return Response(
                status_code=200,
                content=b"{invalid-json",
                headers={
                    "Content-Type": "application/json",
                },
            )

        return Response(
            status_code=200,
            json={
                "records": [
                    {
                        "unexpected_vendor_field": "invalid",
                    },
                ],
                "next_cursor": None,
            },
        )

    transport = MockTransport(
        handle_malformed_response,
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
            ConnectorMalformedResponseError,
            match="Vendor alerts response is malformed",
        ):
            await connector.list_detection_page()


@pytest.mark.asyncio
async def test_list_all_detections_rejects_repeated_cursor() -> None:
    request_count = 0

    def handle_repeated_cursor(
        request: Request,
    ) -> Response:
        nonlocal request_count
        request_count += 1

        if request_count > 2:
            raise AssertionError(
                "Repeated cursor caused another HTTP request",
            )

        return Response(
            status_code=200,
            json={
                "records": [],
                "next_cursor": "cursor-repeated",
            },
        )

    transport = MockTransport(
        handle_repeated_cursor,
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
            ConnectorPaginationError,
            match="Vendor alerts pagination repeated a cursor",
        ):
            await connector.list_all_detections()

    assert request_count == 2


@pytest.mark.parametrize(
    (
        "declared_version",
        "rule_name",
    ),
    [
        ("1.0", None),
        ("1.1", "Impossible travel sign-in"),
        ("1.9", None),
    ],
)
@pytest.mark.asyncio
async def test_list_detection_page_accepts_compatible_response_versions(
    declared_version: str,
    rule_name: str | None,
) -> None:
    def handle_request(request: Request) -> Response:
        record: dict[str, object] = {
            "detection_key": "DET-1001",
            "event_name": "Suspicious sign-in pattern",
            "details": ("Multiple unusual authentication attempts detected."),
            "risk_score": 85,
            "event_time": "2026-08-03T10:00:00Z",
            "tenant_ref": "vendor-tenant-001",
            "observables": [
                {
                    "kind": "ip",
                    "indicator": "192.0.2.10",
                },
            ],
            "affected_entity": {
                "category": "workload",
                "key": "asset-001",
                "label": "application-server-01",
            },
        }

        if rule_name is not None:
            record["rule_name"] = rule_name

        return Response(
            status_code=200,
            headers={
                "X-Connector-Schema-Version": declared_version,
            },
            json={
                "records": [record],
                "next_cursor": None,
            },
        )

    transport = MockTransport(handle_request)

    async with AsyncClient(
        transport=transport,
    ) as http_client:
        connector = VendorAlertsConnector(
            base_url="https://vendor.example",
            api_key="connector-lab-vendor-secret",
            http_client=http_client,
        )

        page = await connector.list_detection_page()

    assert page.records[0].rule_name == rule_name


@pytest.mark.asyncio
async def test_list_detection_page_rejects_incompatible_version_before_payload() -> (
    None
):
    def handle_request(request: Request) -> Response:
        return Response(
            status_code=200,
            headers={
                "X-Connector-Schema-Version": "2.0",
            },
            content=b"api-secret raw-sensitive-payload",
        )

    transport = MockTransport(handle_request)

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
    assert raised.value.supported_version == ContractVersion.parse("1.1")
    assert raised.value.received_version == ContractVersion.parse("2.0")

    representation = repr(raised.value) + repr(vars(raised.value))

    assert "api-secret" not in representation
    assert "raw-sensitive-payload" not in representation


@pytest.mark.asyncio
async def test_list_detection_page_rejects_malformed_contract_version() -> None:
    def handle_request(request: Request) -> Response:
        return Response(
            status_code=200,
            headers={
                "X-Connector-Schema-Version": "v1",
            },
            json={
                "records": [],
                "next_cursor": None,
            },
        )

    transport = MockTransport(handle_request)

    async with AsyncClient(
        transport=transport,
    ) as http_client:
        connector = VendorAlertsConnector(
            base_url="https://vendor.example",
            api_key="connector-lab-vendor-secret",
            http_client=http_client,
        )

        with pytest.raises(
            ConnectorMalformedResponseError,
            match="Vendor alerts schema version is malformed",
        ):
            await connector.list_detection_page()
