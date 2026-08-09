import re
from functools import total_ordering
from typing import Self

from pydantic import BaseModel, ConfigDict, Field

VERSION_PATTERN = re.compile(
    r"(0|[1-9]\d*)\.(0|[1-9]\d*)",
)


@total_ordering
class ContractVersion(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
    )

    major: int = Field(
        ge=0,
        strict=True,
    )
    minor: int = Field(
        ge=0,
        strict=True,
    )

    @classmethod
    def parse(
        cls,
        value: str,
    ) -> Self:
        match = VERSION_PATTERN.fullmatch(value)

        if match is None:
            raise ValueError(
                "Contract version must use canonical major.minor format",
            )

        return cls(
            major=int(match.group(1)),
            minor=int(match.group(2)),
        )

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}"

    def __lt__(
        self,
        other: object,
    ) -> bool:
        if not isinstance(other, ContractVersion):
            return NotImplemented

        return (
            self.major,
            self.minor,
        ) < (
            other.major,
            other.minor,
        )
