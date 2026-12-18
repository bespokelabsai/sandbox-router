"""Control-plane errors and safe provider-error serialization."""

from __future__ import annotations

from bespokelabs.sandbox.authority.errors import (
    AuthenticationError as AuthenticationError,
)
from bespokelabs.sandbox.authority.errors import (
    AuthorizationError as AuthorizationError,
)
from bespokelabs.sandbox.authority.errors import (
    ConflictError as ConflictError,
)
from bespokelabs.sandbox.authority.errors import (
    ControlPlaneError as ControlPlaneError,
)
from bespokelabs.sandbox.authority.errors import (
    FileTooLargeError as FileTooLargeError,
)
from bespokelabs.sandbox.authority.errors import (
    JobCapExceededError as JobCapExceededError,
)
from bespokelabs.sandbox.authority.errors import (
    NotFoundError as NotFoundError,
)
from bespokelabs.sandbox.authority.errors import (
    PolicyDeniedError as PolicyDeniedError,
)
from bespokelabs.sandbox.authority.errors import (
    provider_error_payload as provider_error_payload,
)
from bespokelabs.sandbox.exceptions import (
    ErrorOutcome,
    SandboxCreationError,
    SandboxError,
    SandboxExecutionError,
)


def normalize_provider_error(
    exc: Exception, *, backend: str, op: str
) -> SandboxError:
    """Return a structured provider error without exposing an opaque message."""
    if isinstance(exc, SandboxError):
        if exc.backend is None:
            exc.backend = backend
        if exc.op is None:
            exc.op = op
        if op == "create" and exc.outcome is ErrorOutcome.UNKNOWN:
            exc.retryable = False
        return exc
    error_type = (
        SandboxCreationError if op == "create" else SandboxExecutionError
    )
    return error_type(
        "Provider sandbox operation failed.",
        backend=backend,
        op=op,
        outcome=ErrorOutcome.UNKNOWN,
    )


class ImageBuildError(ControlPlaneError):
    """Raised when building an image from a remote build context fails."""

    def __init__(
        self,
        message: str,
        *,
        backend: str,
        logs: str = "",
    ) -> None:
        super().__init__(message)
        self.backend = backend
        self.logs = logs

    def payload(self) -> dict[str, object]:
        return {
            "code": "build_failed",
            "message": str(self),
            "backend": self.backend,
            "logs": self.logs,
            "retryable": False,
        }
