import pytest
from pydantic import ValidationError

from connector_lab.contracts.catalog import (
    SUPPORTED_CONNECTOR_CONTRACT_CATALOG,
    ConnectorContractCatalog,
)
from connector_lab.contracts.metadata import (
    ConnectorContractMetadata,
)
from connector_lab.contracts.version import ContractVersion


def test_supported_catalog_exposes_deterministic_compatibility_matrix() -> None:
    assert SUPPORTED_CONNECTOR_CONTRACT_CATALOG.model_dump(
        mode="json",
    ) == {
        "entries": [
            {
                "connector_id": "mock-cyber-alerts",
                "capability": "list-alerts",
                "schema_version": "1.0",
            },
            {
                "connector_id": "vendor-detections",
                "capability": "list-alerts",
                "schema_version": "1.0",
            },
            {
                "connector_id": "vendor-detections",
                "capability": "list-alerts",
                "schema_version": "1.1",
            },
        ],
    }


def test_catalog_returns_supported_versions_deterministically() -> None:
    versions = SUPPORTED_CONNECTOR_CONTRACT_CATALOG.versions_for(
        connector_id="vendor-detections",
        capability="list-alerts",
    )

    assert versions == (
        ContractVersion.parse("1.0"),
        ContractVersion.parse("1.1"),
    )


def test_catalog_rejects_duplicate_contract_identity() -> None:
    metadata = ConnectorContractMetadata(
        connector_id="vendor-detections",
        capability="list-alerts",
        schema_version=ContractVersion.parse("1.1"),
    )

    with pytest.raises(
        ValidationError,
        match="contract identities must be unique",
    ):
        ConnectorContractCatalog(
            entries=(
                metadata,
                metadata,
            ),
        )
