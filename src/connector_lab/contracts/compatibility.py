from typing import Protocol, runtime_checkable

from connector_lab.contracts.version import (
    ContractVersion,
)


@runtime_checkable
class ContractCompatibilityPolicy(Protocol):
    def is_compatible(
        self,
        *,
        supported: ContractVersion,
        received: ContractVersion,
    ) -> bool: ...


class SameMajorContractCompatibilityPolicy:
    def is_compatible(
        self,
        *,
        supported: ContractVersion,
        received: ContractVersion,
    ) -> bool:
        return supported.major == received.major
