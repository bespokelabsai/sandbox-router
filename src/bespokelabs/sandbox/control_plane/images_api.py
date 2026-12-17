"""FastAPI routes for per-organization registry credentials and managed images."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import Body, FastAPI, Header, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from bespokelabs.sandbox.authority.errors import provider_error_payload
from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.control_plane.images import ImageService
from bespokelabs.sandbox.exceptions import FeatureNotSupportedError


class RegistryCredentialCreate(BaseModel):
    name: str
    registry: str
    username: str
    secret: str


class ImageImportRequest(BaseModel):
    source_ref: str
    backend: str | None = None
    digest: str | None = None
    credential_id: str | None = None
    shared: bool = False


class ImageReconcileRequest(BaseModel):
    backend: str | None = None


class ImagePrepareRequest(BaseModel):
    backend: str
    gpu_variant: bool = False
    options: dict[str, Any] | None = None


def _not_supported(exc: FeatureNotSupportedError) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        content={"detail": provider_error_payload(exc)},
    )


def install_image_routes(
    app: FastAPI,
    get_service: Callable[[], ImageService | None],
    authenticate: Callable[[str | None, str], Principal],
) -> None:
    """Mount registry-credential and managed-image routes on *app*."""

    def _service() -> ImageService:
        svc = get_service()
        if svc is None:
            raise FeatureNotSupportedError(
                "Image management is not configured on this server.",
                backend="control_plane",
                op="images",
            )
        return svc

    @app.post(
        "/v1/registry-credentials",
        status_code=status.HTTP_201_CREATED,
        response_model=None,
    )
    def create_registry_credential(
        body: RegistryCredentialCreate,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any] | JSONResponse:
        principal = authenticate(authorization, "images:write")
        try:
            record = _service().create_credential(
                principal,
                name=body.name,
                registry=body.registry,
                username=body.username,
                secret=body.secret,
            )
        except FeatureNotSupportedError as exc:
            return _not_supported(exc)
        return record.to_dict()

    @app.get("/v1/registry-credentials", response_model=None)
    def list_registry_credentials(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any] | JSONResponse:
        principal = authenticate(authorization, "images:read")
        try:
            items = _service().list_credentials(principal)
        except FeatureNotSupportedError as exc:
            return _not_supported(exc)
        return {"items": [item.to_dict() for item in items]}

    @app.delete(
        "/v1/registry-credentials/{cred_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        response_model=None,
    )
    def delete_registry_credential(
        cred_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> Response:
        principal = authenticate(authorization, "images:write")
        try:
            _service().delete_credential(principal, cred_id)
        except FeatureNotSupportedError as exc:
            return _not_supported(exc)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.post(
        "/v1/images/import",
        status_code=status.HTTP_202_ACCEPTED,
        response_model=None,
    )
    def import_image(
        body: ImageImportRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any] | JSONResponse:
        principal = authenticate(authorization, "images:write")
        try:
            record = _service().import_image(
                principal,
                source_ref=body.source_ref,
                backend=body.backend,
                digest=body.digest,
                credential_id=body.credential_id,
                shared=body.shared,
            )
        except FeatureNotSupportedError as exc:
            return _not_supported(exc)
        return record.to_dict()

    @app.post("/v1/images/reconcile", response_model=None)
    def reconcile_images(
        body: Annotated[ImageReconcileRequest | None, Body()] = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any] | JSONResponse:
        principal = authenticate(authorization, "images:write")
        try:
            return _service().reconcile(
                principal, backend=body.backend if body is not None else None
            )
        except FeatureNotSupportedError as exc:
            return _not_supported(exc)

    @app.get("/v1/images", response_model=None)
    def list_images(
        include_shared: bool = False,
        backend: str | None = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any] | JSONResponse:
        principal = authenticate(authorization, "images:read")
        try:
            items = _service().list_images(
                principal, include_shared=include_shared, backend=backend
            )
        except FeatureNotSupportedError as exc:
            return _not_supported(exc)
        return {"items": [item.to_dict() for item in items]}

    @app.get("/v1/images/{image_id}", response_model=None)
    def get_image(
        image_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any] | JSONResponse:
        principal = authenticate(authorization, "images:read")
        try:
            return _service().get_image(principal, image_id).to_dict()
        except FeatureNotSupportedError as exc:
            return _not_supported(exc)

    @app.delete(
        "/v1/images/{image_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        response_model=None,
    )
    def delete_image(
        image_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> Response:
        principal = authenticate(authorization, "images:write")
        try:
            _service().delete_image(principal, image_id)
        except FeatureNotSupportedError as exc:
            return _not_supported(exc)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.post(
        "/v1/images/{image_id}/prepare",
        status_code=status.HTTP_202_ACCEPTED,
        response_model=None,
    )
    def prepare_image(
        image_id: str,
        body: ImagePrepareRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any] | JSONResponse:
        principal = authenticate(authorization, "images:write")
        try:
            record = _service().prepare_image(
                principal,
                image_id,
                backend=body.backend,
                gpu_variant=body.gpu_variant,
                options=body.options,
            )
        except FeatureNotSupportedError as exc:
            return _not_supported(exc)
        return record.to_dict()

    @app.get("/v1/images/{image_id}/artifacts", response_model=None)
    def list_image_artifacts(
        image_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any] | JSONResponse:
        principal = authenticate(authorization, "images:read")
        try:
            items = _service().list_artifacts(principal, image_id)
        except FeatureNotSupportedError as exc:
            return _not_supported(exc)
        return {"items": [item.to_dict() for item in items]}
