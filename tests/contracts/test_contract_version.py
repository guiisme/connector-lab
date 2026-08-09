import pytest
from pydantic import ValidationError

from connector_lab.contracts.version import (
    ContractVersion,
)


def test_contract_version_is_immutable_and_serializable() -> None:
    version = ContractVersion(
        major=1,
        minor=2,
    )

    assert version.major == 1
    assert version.minor == 2
    assert str(version) == "1.2"

    with pytest.raises(
        ValidationError,
        match="Instance is frozen",
    ):
        version.minor = 3


@pytest.mark.parametrize(
    (
        "raw_version",
        "expected_version",
    ),
    [
        ("0.0", ContractVersion(major=0, minor=0)),
        ("1.0", ContractVersion(major=1, minor=0)),
        ("12.34", ContractVersion(major=12, minor=34)),
    ],
)
def test_contract_version_parses_canonical_values(
    raw_version: str,
    expected_version: ContractVersion,
) -> None:
    assert ContractVersion.parse(raw_version) == (expected_version)


def test_contract_version_orders_by_major_and_minor() -> None:
    versions = [
        ContractVersion(major=2, minor=0),
        ContractVersion(major=1, minor=10),
        ContractVersion(major=1, minor=2),
    ]

    assert sorted(versions) == [
        ContractVersion(major=1, minor=2),
        ContractVersion(major=1, minor=10),
        ContractVersion(major=2, minor=0),
    ]


@pytest.mark.parametrize(
    "raw_version",
    [
        "",
        "1",
        "1.",
        ".0",
        "1.0.0",
        "01.0",
        "1.00",
        "-1.0",
        "1.-1",
        "v1.0",
        "1.a",
        " 1.0 ",
    ],
)
def test_contract_version_rejects_noncanonical_values(
    raw_version: str,
) -> None:
    with pytest.raises(
        ValueError,
        match=("Contract version must use canonical major.minor format"),
    ):
        ContractVersion.parse(raw_version)


@pytest.mark.parametrize(
    (
        "field_name",
        "invalid_value",
    ),
    [
        ("major", -1),
        ("minor", -1),
        ("major", True),
        ("minor", False),
    ],
)
def test_contract_version_rejects_invalid_components(
    field_name: str,
    invalid_value: int | bool,
) -> None:
    version_data: dict[str, object] = {
        "major": 1,
        "minor": 0,
    }
    version_data[field_name] = invalid_value

    with pytest.raises(ValidationError):
        ContractVersion.model_validate(version_data)
