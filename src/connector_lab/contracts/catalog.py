from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    model_validator,
)

from connector_lab.contracts.metadata import (
    ConnectorContractMetadata,
)
from connector_lab.contracts.version import ContractVersion


class ConnectorContractCatalog(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
    )

    entries: tuple[ConnectorContractMetadata, ...]

    @model_validator(mode="after")
    def validate_unique_contract_identities(
        self,
    ) -> Self:
        identities = [
            (
                entry.connector_id,
                entry.capability,
                str(entry.schema_version),
            )
            for entry in self.entries
        ]

        if len(set(identities)) != len(identities):
            raise ValueError(
                "contract identities must be unique",
            )

        return self

    def versions_for(
        self,
        *,
        connector_id: str,
        capability: str,
    ) -> tuple[ContractVersion, ...]:
        return tuple(
            sorted(
                entry.schema_version
                for entry in self.entries
                if entry.connector_id == connector_id and entry.capability == capability
            ),
        )


SUPPORTED_CONNECTOR_CONTRACT_CATALOG = ConnectorContractCatalog(
    entries=(
        ConnectorContractMetadata(
            connector_id="mock-cyber-alerts",
            capability="list-alerts",
            schema_version=ContractVersion.parse("1.0"),
        ),
        ConnectorContractMetadata(
            connector_id="vendor-detections",
            capability="list-alerts",
            schema_version=ContractVersion.parse("1.0"),
        ),
        ConnectorContractMetadata(
            connector_id="vendor-detections",
            capability="list-alerts",
            schema_version=ContractVersion.parse("1.1"),
        ),
    ),
)
