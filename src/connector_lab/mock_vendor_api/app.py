from datetime import UTC, datetime
from typing import Annotated

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    status,
)
from fastapi.responses import JSONResponse

from connector_lab.contracts.version import ContractVersion
from connector_lab.mock_vendor_api.auth import (
    require_vendor_api_key,
)
from connector_lab.mock_vendor_api.models import (
    VendorAffectedEntity,
    VendorDetection,
    VendorDetectionPage,
    VendorEntityCategory,
    VendorObservable,
    VendorObservableKind,
)

SCHEMA_VERSION_HEADER = "X-Connector-Schema-Version"
LEGACY_SCHEMA_VERSION = ContractVersion.parse("1.0")
ADDITIVE_SCHEMA_VERSION = ContractVersion.parse("1.1")
INCOMPATIBLE_SCHEMA_VERSION = ContractVersion.parse("2.0")


def build_detections() -> tuple[VendorDetection, ...]:
    return (
        VendorDetection(
            detection_key="DET-1001",
            event_name="Suspicious sign-in pattern",
            details=("Multiple unusual authentication attempts detected."),
            risk_score=85,
            event_time=datetime(
                2026,
                8,
                3,
                10,
                0,
                tzinfo=UTC,
            ),
            rule_name="Impossible travel sign-in",
            tenant_ref="vendor-tenant-001",
            observables=(
                VendorObservable(
                    kind=VendorObservableKind.IP,
                    indicator="192.0.2.10",
                ),
            ),
            affected_entity=VendorAffectedEntity(
                category=VendorEntityCategory.WORKLOAD,
                key="asset-001",
                label="application-server-01",
            ),
        ),
        VendorDetection(
            detection_key="DET-1002",
            event_name="Unexpected domain communication",
            details=("A protected workload contacted an unusual domain."),
            risk_score=45,
            event_time=datetime(
                2026,
                8,
                3,
                10,
                5,
                tzinfo=UTC,
            ),
            rule_name="Suspicious domain communication",
            tenant_ref="vendor-tenant-001",
            observables=(
                VendorObservable(
                    kind=VendorObservableKind.DOMAIN,
                    indicator="example.test",
                ),
            ),
            affected_entity=VendorAffectedEntity(
                category=VendorEntityCategory.CLOUD_OBJECT,
                key="cloud-object-002",
                label="analytics-workload",
            ),
        ),
    )


def resolve_cursor(
    cursor: str | None,
) -> int:
    if cursor is None:
        return 0

    if not cursor.startswith("cursor-"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid cursor",
        )

    cursor_position = cursor.removeprefix("cursor-")

    try:
        item_number = int(cursor_position)
    except ValueError as error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid cursor",
        ) from error

    start_index = item_number - 1

    if start_index < 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid cursor",
        )

    return start_index


def resolve_schema_version(
    requested_version: str | None,
) -> ContractVersion:
    if requested_version == str(ADDITIVE_SCHEMA_VERSION):
        return ADDITIVE_SCHEMA_VERSION

    if requested_version == str(INCOMPATIBLE_SCHEMA_VERSION):
        return INCOMPATIBLE_SCHEMA_VERSION

    return LEGACY_SCHEMA_VERSION


def create_app() -> FastAPI:
    api = FastAPI(
        title="Mock Vendor Detection API",
        description=("Educational cursor-paginated security detection API."),
    )
    detections = build_detections()

    @api.get(
        "/detections",
        response_model=VendorDetectionPage,
    )
    def list_detections(
        _: Annotated[
            None,
            Depends(require_vendor_api_key),
        ],
        limit: Annotated[
            int,
            Query(ge=1, le=100),
        ] = 50,
        cursor: str | None = None,
        schema_version: Annotated[
            str | None,
            Header(alias=SCHEMA_VERSION_HEADER),
        ] = None,
    ) -> JSONResponse:
        start_index = resolve_cursor(cursor)

        if cursor is not None and start_index >= len(detections):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid cursor",
            )

        end_index = start_index + limit
        records = detections[start_index:end_index]

        next_cursor: str | None = None

        if end_index < len(detections):
            next_cursor = f"cursor-{end_index + 1}"

        page = VendorDetectionPage(
            records=records,
            next_cursor=next_cursor,
        )
        selected_version = resolve_schema_version(schema_version)

        if selected_version == INCOMPATIBLE_SCHEMA_VERSION:
            payload = {
                "items": [
                    {
                        "id": record.detection_key,
                        "risk": record.risk_score,
                    }
                    for record in records
                ],
                "continuation": next_cursor,
            }
        elif selected_version == LEGACY_SCHEMA_VERSION:
            payload = page.model_dump(
                mode="json",
                exclude={
                    "records": {
                        "__all__": {
                            "rule_name",
                        },
                    },
                },
            )
        else:
            payload = page.model_dump(mode="json")

        return JSONResponse(
            content=payload,
            headers={
                SCHEMA_VERSION_HEADER: str(selected_version),
            },
        )

    return api


app = create_app()
