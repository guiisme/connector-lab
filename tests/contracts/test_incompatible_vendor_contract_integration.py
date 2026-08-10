import pytest
from httpx import (
    AsyncClient,
    MockTransport,
    Request,
    Response,
)

from connector_lab.client.errors import (
    ConnectorContractVersionError,
)
from connector_lab.client.vendor_alerts_connector import (
    VendorAlertsConnector,
)
from connector_lab.client.vendor_alerts_models import (
    VendorDetection,
)
from connector_lab.domain.security_alert import (
    CanonicalSecurityAlert,
)
from connector_lab.normalization.sources import (
    VendorDetectionNormalizedAlertSource,
)
from connector_lab.observability.events import (
    OperationalEvent,
    OperationalEventOutcome,
)
from connector_lab.observability.metrics import (
    ConnectorFailureCategory,
    ConnectorMetricObservation,
    ConnectorMetricOutcome,
)
from connector_lab.workflows.multi_vendor_alert_normalization import (
    MultiVendorAlertNormalizationWorkflow,
)


class SpyNormalizationAdapter:
    def __init__(self) -> None:
        self.call_count = 0

    @property
    def vendor(self) -> str:
        return "mock-vendor"

    def normalize(
        self,
        alert: VendorDetection,
    ) -> CanonicalSecurityAlert:
        self.call_count += 1
        raise AssertionError(
            "Normalization must not receive an incompatible payload",
        )


class RecordingEvents:
    def __init__(self) -> None:
        self.items: list[OperationalEvent] = []

    def record(
        self,
        event: OperationalEvent,
    ) -> None:
        self.items.append(event)


class RecordingMetrics:
    def __init__(self) -> None:
        self.items: list[ConnectorMetricObservation] = []

    def record(
        self,
        observation: ConnectorMetricObservation,
    ) -> None:
        self.items.append(observation)


@pytest.mark.asyncio
async def test_incompatible_schema_is_rejected_before_normalization() -> None:
    def handle_request(request: Request) -> Response:
        assert request.headers["X-Connector-Schema-Version"] == "1.1"

        return Response(
            status_code=200,
            headers={
                "X-Connector-Schema-Version": "2.0",
            },
            content=b"api-secret raw-sensitive-payload",
        )

    transport = MockTransport(handle_request)
    adapter = SpyNormalizationAdapter()
    events = RecordingEvents()
    metrics = RecordingMetrics()
    clock = iter([10.0, 10.5])

    async with AsyncClient(
        transport=transport,
    ) as http_client:
        connector = VendorAlertsConnector(
            base_url="https://vendor.example",
            api_key="connector-lab-vendor-secret",
            http_client=http_client,
        )
        source = VendorDetectionNormalizedAlertSource(
            connector=connector,
            adapter=adapter,
        )
        workflow = MultiVendorAlertNormalizationWorkflow(
            sources=(source,),
            event_recorder=events,
            metrics_recorder=metrics,
            correlation_id_provider=lambda: "correlation-contract-001",
            monotonic_provider=clock.__next__,
        )

        with pytest.raises(
            ConnectorContractVersionError,
        ) as raised:
            await workflow.run()

    assert adapter.call_count == 0
    assert raised.value.vendor == "mock-vendor"
    assert str(raised.value.supported_version) == "1.1"
    assert str(raised.value.received_version) == "2.0"

    assert events.items[-1].outcome is (OperationalEventOutcome.FAILED)
    assert events.items[-1].error_type == ("ConnectorContractVersionError")
    assert metrics.items[-1].outcome is (ConnectorMetricOutcome.FAILED)
    assert metrics.items[-1].failure_category is (
        ConnectorFailureCategory.CONTRACT_VERSION
    )

    telemetry = repr(events.items) + repr(metrics.items)

    assert "api-secret" not in telemetry
    assert "raw-sensitive-payload" not in telemetry
