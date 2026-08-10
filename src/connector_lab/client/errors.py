from connector_lab.contracts.version import ContractVersion


class ConnectorAuthenticationError(Exception):
    """Raised when the external API rejects connector credentials."""


class ConnectorPaginationError(Exception):
    """Raised when pagination metadata is inconsistent."""


class ConnectorTimeoutError(Exception):
    """Raised when the external API does not respond within the timeout."""


class ConnectorConnectionError(Exception):
    """Raised when the connector cannot reach the external API."""


class ConnectorRateLimitError(Exception):
    """Raised when rate-limit retries are exhausted."""


class ConnectorAuthorizationError(Exception):
    """Raised when connector credentials lack required authorization."""


class ConnectorJobTimeoutError(Exception):
    """Raised when asynchronous job polling exceeds its global timeout."""


class ConnectorJobFailedError(Exception):
    """Raised when an asynchronous security job fails."""


class ConnectorJobCancelledError(Exception):
    """Raised when an asynchronous security job is cancelled."""


class ConnectorMalformedResponseError(Exception):
    """Raised when an external API returns an incompatible response."""


class ConnectorContractVersionError(Exception):
    """Raised when a connector receives an incompatible contract version."""

    def __init__(
        self,
        *,
        vendor: str,
        supported_version: ContractVersion,
        received_version: ContractVersion,
    ) -> None:
        self.vendor = vendor
        self.supported_version = supported_version
        self.received_version = received_version
        super().__init__(
            f"{vendor} returned an incompatible connector contract version",
        )
