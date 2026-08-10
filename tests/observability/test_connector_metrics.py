from connector_lab.observability.metrics import (
    ConnectorFailureCategory,
    ConnectorMetricObservation,
    ConnectorMetricOutcome,
    ConnectorTelemetrySnapshot,
    InMemoryConnectorMetricsRecorder,
)


def test_metrics_recorder_returns_immutable_typed_snapshot() -> None:
    recorder = InMemoryConnectorMetricsRecorder()

    recorder.record(
        ConnectorMetricObservation(
            component="security_jobs_connector",
            operation="create_job",
            outcome=ConnectorMetricOutcome.SUCCEEDED,
            duration_seconds=0.25,
        ),
    )
    recorder.record(
        ConnectorMetricObservation(
            component="security_jobs_connector",
            operation="create_job",
            outcome=ConnectorMetricOutcome.FAILED,
            duration_seconds=0.5,
            failure_category=(ConnectorFailureCategory.AUTHENTICATION),
        ),
    )

    snapshot = recorder.snapshot()

    assert snapshot.total_requests == 2
    assert snapshot.successful_requests == 1
    assert snapshot.failed_requests == 1
    assert snapshot.authentication_failures == 1
    assert snapshot.connection_failures == 0
    assert snapshot.request_timeouts == 0
    assert snapshot.job_timeouts == 0
    assert snapshot.durations_seconds == (
        0.25,
        0.5,
    )
    assert snapshot.contract_version_failures == 0

    recorder.record(
        ConnectorMetricObservation(
            component="security_jobs_connector",
            operation="get_job",
            outcome=ConnectorMetricOutcome.SUCCEEDED,
            duration_seconds=0.1,
        ),
    )

    assert snapshot.total_requests == 2
    assert snapshot.durations_seconds == (
        0.25,
        0.5,
    )


def test_snapshot_preserves_correlated_metric_observations() -> None:
    recorder = InMemoryConnectorMetricsRecorder()
    observation = ConnectorMetricObservation(
        correlation_id="scan-correlation-metrics",
        component="security_jobs_connector",
        operation="create_job",
        outcome=ConnectorMetricOutcome.SUCCEEDED,
        duration_seconds=0.25,
    )

    recorder.record(observation)

    snapshot = recorder.snapshot()

    assert snapshot.observations == (observation,)
    assert snapshot.observations[0].correlation_id == ("scan-correlation-metrics")

    recorder.record(
        ConnectorMetricObservation(
            correlation_id="another-correlation",
            component="security_jobs_connector",
            operation="get_job",
            outcome=ConnectorMetricOutcome.SUCCEEDED,
            duration_seconds=0.1,
        ),
    )

    assert snapshot.observations == (observation,)


def test_metrics_recorder_counts_contract_version_failures() -> None:
    recorder = InMemoryConnectorMetricsRecorder()
    recorder.record(
        ConnectorMetricObservation(
            component=("multi_vendor_alert_normalization:mock-vendor"),
            operation="list_normalized_alerts",
            outcome=ConnectorMetricOutcome.FAILED,
            duration_seconds=0.5,
            failure_category=(ConnectorFailureCategory.CONTRACT_VERSION),
        ),
    )

    snapshot = recorder.snapshot()

    assert snapshot.total_requests == 1
    assert snapshot.failed_requests == 1
    assert snapshot.contract_version_failures == 1


def test_telemetry_snapshot_preserves_legacy_construction() -> None:
    snapshot = ConnectorTelemetrySnapshot(
        total_requests=0,
        successful_requests=0,
        failed_requests=0,
        authentication_failures=0,
        connection_failures=0,
        request_timeouts=0,
        job_timeouts=0,
        durations_seconds=(),
        observations=(),
    )

    assert snapshot.contract_version_failures == 0
