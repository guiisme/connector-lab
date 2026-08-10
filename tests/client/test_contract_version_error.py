from connector_lab.client.errors import (
    ConnectorContractVersionError,
)
from connector_lab.contracts.version import ContractVersion


def test_contract_version_error_preserves_safe_context() -> None:
    supported_version = ContractVersion.parse("1.1")
    received_version = ContractVersion.parse("2.0")

    error = ConnectorContractVersionError(
        vendor="mock-vendor",
        supported_version=supported_version,
        received_version=received_version,
    )

    assert str(error) == (
        "mock-vendor returned an incompatible connector contract version"
    )
    assert error.vendor == "mock-vendor"
    assert error.supported_version == supported_version
    assert error.received_version == received_version
    assert vars(error) == {
        "vendor": "mock-vendor",
        "supported_version": supported_version,
        "received_version": received_version,
    }

    representation = repr(error) + repr(vars(error))

    assert "api-secret" not in representation
    assert "raw-sensitive-payload" not in representation
