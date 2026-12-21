"""RFC 7807 Problem Details models and FastAPI exception handlers."""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field


class ProblemDetails(BaseModel):
    """RFC 7807 compliant error payload."""

    type: str = Field(default="about:blank")
    title: str
    status: int
    detail: str
    instance: str | None = None
    policy_id: str | None = None
    control_ids: list[str] = Field(default_factory=list)


class ProblemDetailsError(Exception):
    """Application error serialized as RFC 7807 application/problem+json."""

    def __init__(
        self,
        *,
        status: int,
        title: str,
        detail: str,
        type_uri: str = "about:blank",
        policy_id: str | None = None,
        control_ids: list[str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status = status
        self.title = title
        self.detail = detail
        self.type_uri = type_uri
        self.policy_id = policy_id
        self.control_ids = control_ids or []
        self.headers = headers or {}


def register_exception_handlers(app: FastAPI) -> None:
    """Attach RFC 7807 exception handlers to the FastAPI application."""

    @app.exception_handler(ProblemDetailsError)
    async def handle_problem_details(
        request: Request, exc: ProblemDetailsError
    ) -> JSONResponse:
        payload = ProblemDetails(
            type=exc.type_uri,
            title=exc.title,
            status=exc.status,
            detail=exc.detail,
            instance=str(request.url.path),
            policy_id=exc.policy_id,
            control_ids=exc.control_ids,
        )
        return JSONResponse(
            status_code=exc.status,
            content=payload.model_dump(exclude_none=True),
            media_type="application/problem+json",
            headers=exc.headers,
        )
