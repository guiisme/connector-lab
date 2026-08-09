import pytest

from connector_lab.contracts.compatibility import (
    ContractCompatibilityPolicy,
    SameMajorContractCompatibilityPolicy,
)
from connector_lab.contracts.version import (
    ContractVersion,
)


def test_same_major_policy_satisfies_contract() -> None:
    policy = SameMajorContractCompatibilityPolicy()

    assert isinstance(
        policy,
        ContractCompatibilityPolicy,
    )


@pytest.mark.parametrize(
    (
        "supported",
        "received",
    ),
    [
        (
            ContractVersion(major=1, minor=0),
            ContractVersion(major=1, minor=0),
        ),
        (
            ContractVersion(major=1, minor=0),
            ContractVersion(major=1, minor=5),
        ),
        (
            ContractVersion(major=1, minor=5),
            ContractVersion(major=1, minor=0),
        ),
        (
            ContractVersion(major=0, minor=0),
            ContractVersion(major=0, minor=99),
        ),
    ],
)
def test_same_major_versions_are_compatible(
    supported: ContractVersion,
    received: ContractVersion,
) -> None:
    policy = SameMajorContractCompatibilityPolicy()

    assert (
        policy.is_compatible(
            supported=supported,
            received=received,
        )
        is True
    )


@pytest.mark.parametrize(
    (
        "supported",
        "received",
    ),
    [
        (
            ContractVersion(major=1, minor=0),
            ContractVersion(major=2, minor=0),
        ),
        (
            ContractVersion(major=2, minor=0),
            ContractVersion(major=1, minor=9),
        ),
        (
            ContractVersion(major=0, minor=5),
            ContractVersion(major=1, minor=0),
        ),
        (
            ContractVersion(major=10, minor=0),
            ContractVersion(major=11, minor=0),
        ),
    ],
)
def test_different_major_versions_are_incompatible(
    supported: ContractVersion,
    received: ContractVersion,
) -> None:
    policy = SameMajorContractCompatibilityPolicy()

    assert (
        policy.is_compatible(
            supported=supported,
            received=received,
        )
        is False
    )
