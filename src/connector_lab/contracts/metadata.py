from typing import Annotated

from pydantic import (
    BaseModel,
    ConfigDict,
    StringConstraints,
    field_serializer,
    field_validator,
)

from connector_lab.contracts.version import (
    ContractVersion,
)

NonBlankText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
    ),
]


class ConnectorContractMetadata(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
    )

    connector_id: NonBlankText
    capability: NonBlankText
    schema_version: ContractVersion

    @field_validator(
        "schema_version",
        mode="before",
    )
    @classmethod
    def parse_schema_version(
        cls,
        value: object,
    ) -> object:
        if isinstance(value, str):
            return ContractVersion.parse(value)

        return value

    @field_serializer("schema_version")
    def serialize_schema_version(
        self,
        version: ContractVersion,
    ) -> str:
        return str(version)
