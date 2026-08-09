import pytest
from pydantic import ValidationError

from connector_lab.contracts.metadata import (
    ConnectorContractMetadata,
)
from connector_lab.contracts.version import (
    ContractVersion,
)


def test_contract_metadata_preserves_and_serializes_fields() -> None:
    metadata = ConnectorContractMetadata(
        connector_id=" vendor-detections ",
        capability=" list-alerts ",
        schema_version=ContractVersion(
            major=1,
            minor=0,
        ),
    )

    assert metadata.connector_id == "vendor-detections"
    assert metadata.capability == "list-alerts"
    assert metadata.schema_version == ContractVersion(
        major=1,
        minor=0,
    )
    assert metadata.model_dump() == {
        "connector_id": "vendor-detections",
        "capability": "list-alerts",
        "schema_version": "1.0",
    }

    with pytest.raises(
        ValidationError,
        match="Instance is frozen",
    ):
        metadata.capability = "changed"


def test_contract_metadata_parses_canonical_version() -> None:
    metadata = ConnectorContractMetadata.model_validate(
        {
            "connector_id": "vendor-detections",
            "capability": "list-alerts",
            "schema_version": "1.2",
        },
    )

    assert metadata.schema_version == ContractVersion(
        major=1,
        minor=2,
    )


@pytest.mark.parametrize(
    "field_name",
    [
        "connector_id",
        "capability",
    ],
)
def test_contract_metadata_rejects_blank_identity(
    field_name: str,
) -> None:
    metadata_data: dict[str, object] = {
        "connector_id": "vendor-detections",
        "capability": "list-alerts",
        "schema_version": "1.0",
    }
    metadata_data[field_name] = "   "

    with pytest.raises(ValidationError):
        ConnectorContractMetadata.model_validate(
            metadata_data,
        )


def test_contract_metadata_rejects_noncanonical_version() -> None:
    with pytest.raises(
        ValidationError,
        match=("Contract version must use canonical major.minor format"),
    ):
        ConnectorContractMetadata.model_validate(
            {
                "connector_id": "vendor-detections",
                "capability": "list-alerts",
                "schema_version": "01.0",
            },
        )


def test_contract_metadata_rejects_unknown_fields() -> None:
    with pytest.raises(
        ValidationError,
        match="Extra inputs are not permitted",
    ):
        ConnectorContractMetadata.model_validate(
            {
                "connector_id": "vendor-detections",
                "capability": "list-alerts",
                "schema_version": "1.0",
                "transport": "http",
            },
        )
