"""Exception hierarchy and structured error details for sandbox operations."""

from __future__ import annotations

import re
from enum import Enum
from typing import Any


class ErrorCode(str, Enum):
    """Stable, machine-readable error codes.

    Prefer matching on the exception *type* in Python; ``code`` exists for
    logging, metrics, retry policies, and serialized/cross-process contexts
    where the class object isn't available.
    """

    UNKNOWN = "unknown"
    BACKEND_NOT_INSTALLED = "backend_not_installed"
    CONFIGURATION = "configuration"
    CREATION_FAILED = "creation_failed"
    EXECUTION_FAILED = "execution_failed"
    COMMAND_FAILED = "command_failed"
    TIMEOUT = "timeout"
    CONNECTION = "connection"
    AUTHENTICATION = "authentication"
    NOT_FOUND = "not_found"
    PATH_NOT_FOUND = "path_not_found"
    CONFLICT = "conflict"
    FEATURE_NOT_SUPPORTED = "feature_not_supported"
    WORKSPACE = "workspace"
    QUOTA_EXCEEDED = "quota_exceeded"
    RATE_LIMITED = "rate_limited"
    CAPACITY_UNAVAILABLE = "capacity_unavailable"
    TOKEN_SOURCE = "token_source"


class ErrorOutcome(str, Enum):
    """Whether an operation is known to have succeeded or failed without side effects.

    ``UNKNOWN`` is deliberately conservative: callers must not retry a create
    whose provider-side outcome could not be established.  Exceptions carry
    ``FAILED`` or ``UNKNOWN``; result types such as :class:`DestroyResult` also
    use ``SUCCEEDED`` when termination is confirmed.
    """

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNKNOWN = "unknown"


class SandboxError(Exception):
    """Base exception for all sandbox errors.

    Beyond a message, it can carry structured context so callers react
    programmatically instead of parsing strings:

    - ``code``      a stable :class:`ErrorCode` (each subtype sets a default)
    - ``backend``   which backend raised it (e.g. ``"daytona"``)
    - ``op``        the operation in flight (e.g. ``"create"``, ``"exec"``)
    - ``retryable`` whether retrying the operation might succeed
    - ``outcome``   whether failure is proven or provider state is unknown
    - ``context``   extra detail (exit codes, paths, …)
    - ``provider_message`` bounded original message from the provider SDK, when available

    The original cause is preserved through ``raise … from`` (``__cause__``).
    Construction stays backward compatible: ``SandboxError("message")`` works
    and ``str(err)`` is just the message — a compact ``[…]`` suffix is added
    only when structured fields are set.
    """

    code: ErrorCode = ErrorCode.UNKNOWN
    retryable: bool = False

    def __init__(
        self,
        message: str = "",
        *,
        backend: str | None = None,
        op: str | None = None,
        context: dict[str, Any] | None = None,
        retryable: bool | None = None,
        code: ErrorCode | None = None,
        outcome: ErrorOutcome | str = ErrorOutcome.FAILED,
        provider_message: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.backend = backend
        self.op = op
        self.context: dict[str, Any] = dict(context) if context else {}
        if code is not None:
            self.code = code
        if retryable is not None:
            self.retryable = retryable
        resolved_outcome = ErrorOutcome(outcome)
        if resolved_outcome is ErrorOutcome.SUCCEEDED:
            raise ValueError(
                "SandboxError outcome cannot be ErrorOutcome.SUCCEEDED"
            )
        self.outcome = resolved_outcome
        self.provider_message = provider_message

    def __str__(self) -> str:
        # Backward compatible: with no structured fields, this is the message.
        parts: list[str] = []
        if self.backend:
            parts.append(f"backend={self.backend}")
        if self.op:
            parts.append(f"op={self.op}")
        if self.context:
            parts.append(", ".join(f"{k}={v}" for k, v in self.context.items()))
        if not parts:
            return self.message
        head = f"code={self.code.value}"
        if self.retryable:
            head += ", retryable"
        return f"{self.message} [{head}; {'; '.join(parts)}]"


class BackendNotInstalledError(SandboxError):
    """Required pip package for a backend is not installed."""

    code = ErrorCode.BACKEND_NOT_INSTALLED


class SandboxConfigurationError(SandboxError):
    """Invalid configuration or arguments (e.g. an unknown backend or a bad manifest entry)."""

    code = ErrorCode.CONFIGURATION


class SandboxCreationError(SandboxError):
    """Sandbox creation failed."""

    code = ErrorCode.CREATION_FAILED


class SandboxExecutionError(SandboxError):
    """Code or command execution failed."""

    code = ErrorCode.EXECUTION_FAILED


class CommandFailedError(SandboxExecutionError):
    """A command or code snippet exited non-zero.

    Carries ``exit_code`` / ``stdout`` / ``stderr`` for inspection; the exit
    code is also mirrored into ``context``.
    """

    code = ErrorCode.COMMAND_FAILED

    def __init__(
        self,
        message: str = "",
        *,
        exit_code: int | None = None,
        stdout: str | None = None,
        stderr: str | None = None,
        backend: str | None = None,
        op: str | None = None,
        context: dict[str, Any] | None = None,
        retryable: bool | None = None,
        code: ErrorCode | None = None,
        outcome: ErrorOutcome | str = ErrorOutcome.FAILED,
        provider_message: str | None = None,
    ) -> None:
        ctx = dict(context) if context else {}
        if exit_code is not None:
            ctx.setdefault("exit_code", exit_code)
        super().__init__(
            message,
            backend=backend,
            op=op,
            context=ctx,
            retryable=retryable,
            code=code,
            outcome=outcome,
            provider_message=provider_message,
        )
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr


class SandboxTimeoutError(SandboxError, TimeoutError):
    """An operation timed out. Retryable.

    Inherits from both :class:`SandboxError` and builtin :class:`TimeoutError`
    so callers catching either exception class handle timeouts cleanly.
    """

    code = ErrorCode.TIMEOUT
    retryable = True


class SandboxConnectionError(SandboxError):
    """A transport/network failure talking to the backend. Retryable."""

    code = ErrorCode.CONNECTION
    retryable = True


class SandboxAuthenticationError(SandboxCreationError):
    """A provider rejected its server-owned credentials."""

    code = ErrorCode.AUTHENTICATION


class SandboxPermissionDeniedError(SandboxAuthenticationError):
    """A provider refused an operation for insufficient permissions (HTTP 403)."""

    status_code: int = 403


class TokenSourceError(SandboxError):
    """A caller-provided token source refused or failed to issue a token.

    Distinct from service HTTP 401/403 responses so callers can tell an
    issuer-side refusal apart from a rejection by the sandbox or job service.
    The original issuer exception is preserved on :attr:`cause` without copying
    its message into :attr:`message` or chaining it on ``__cause__`` (so
    tracebacks and ``logger.exception`` never leak raw issuer exception text).
    """

    code = ErrorCode.TOKEN_SOURCE
    retryable = False

    def __init__(
        self,
        message: str = "",
        *,
        backend: str | None = None,
        op: str | None = None,
        context: dict[str, Any] | None = None,
        retryable: bool | None = None,
        code: ErrorCode | None = None,
        outcome: ErrorOutcome | str = ErrorOutcome.FAILED,
        provider_message: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(
            message,
            backend=backend,
            op=op,
            context=context,
            retryable=retryable,
            code=code,
            outcome=outcome,
            provider_message=provider_message,
        )
        self.cause: BaseException | None = cause

    def __repr__(self) -> str:
        return (
            f"TokenSourceError(message={self.message!r}, "
            f"code={self.code.value!r}, op={self.op!r})"
        )


class SandboxNotFoundError(SandboxError):
    """A referenced sandbox, session, or snapshot does not exist.

    Defaults ``context["resource"]`` to ``"sandbox"`` so callers can
    distinguish a missing sandbox from a missing path via either the
    exception class or ``context.get("resource")``.
    """

    code = ErrorCode.NOT_FOUND

    def __init__(
        self,
        message: str = "",
        *,
        backend: str | None = None,
        op: str | None = None,
        context: dict[str, Any] | None = None,
        retryable: bool | None = None,
        code: ErrorCode | None = None,
        outcome: ErrorOutcome | str = ErrorOutcome.FAILED,
        provider_message: str | None = None,
    ) -> None:
        ctx = dict(context) if context else {}
        ctx.setdefault("resource", "sandbox")
        super().__init__(
            message,
            backend=backend,
            op=op,
            context=ctx,
            retryable=retryable,
            code=code,
            outcome=outcome,
            provider_message=provider_message,
        )


class SandboxPathNotFoundError(SandboxError):
    """A referenced file or directory path does not exist inside a sandbox.

    Defaults ``context["resource"]`` to ``"path"`` so callers can distinguish
    a missing path from a missing sandbox via either the exception class or
    ``context.get("resource")``.
    """

    code = ErrorCode.PATH_NOT_FOUND

    def __init__(
        self,
        message: str = "",
        *,
        backend: str | None = None,
        op: str | None = None,
        context: dict[str, Any] | None = None,
        retryable: bool | None = None,
        code: ErrorCode | None = None,
        outcome: ErrorOutcome | str = ErrorOutcome.FAILED,
        provider_message: str | None = None,
    ) -> None:
        ctx = dict(context) if context else {}
        ctx.setdefault("resource", "path")
        super().__init__(
            message,
            backend=backend,
            op=op,
            context=ctx,
            retryable=retryable,
            code=code,
            outcome=outcome,
            provider_message=provider_message,
        )


class SandboxConflictError(SandboxError):
    """A resource already exists or conflicts with current provider state."""

    code = ErrorCode.CONFLICT
    retryable = False


class FeatureNotSupportedError(SandboxError):
    """The requested feature is not supported by this backend."""

    code = ErrorCode.FEATURE_NOT_SUPPORTED


class CapabilityNotSupportedError(FeatureNotSupportedError):
    """Raised at admission when a backend lacks a required capability."""

    def __init__(
        self,
        message: str,
        *,
        capability: str,
        backend: str | None = None,
        op: str | None = None,
        **kwargs: Any,
    ) -> None:
        self.capability = capability
        super().__init__(message, backend=backend, op=op, **kwargs)


class WorkspaceError(SandboxError):
    """Materializing a workspace manifest or transferring files failed."""

    code = ErrorCode.WORKSPACE


class SandboxQuotaError(SandboxError):
    """A provider quota or billing/account limit was exceeded."""

    code = ErrorCode.QUOTA_EXCEEDED
    retryable = False


class SandboxRateLimitError(SandboxError):
    """A provider rate limit (e.g. HTTP 429) throttled the request. Retryable."""

    code = ErrorCode.RATE_LIMITED
    retryable = True


class SandboxCapacityError(SandboxError):
    """The provider has no capacity available for the requested shape. Retryable."""

    code = ErrorCode.CAPACITY_UNAVAILABLE
    retryable = True


_MAX_PROVIDER_MESSAGE_LENGTH = 2048

_FILE_OPS: frozenset[str] = frozenset(
    {"read_file", "write_file", "list_files", "upload_file", "download_file"}
)

_MISSING_SANDBOX_RE = re.compile(
    r"(?<![/'\"`\\])(?<!file )(?<!path )(?<!directory )(?<!dir )"
    r"(?<!open )(?<!stat )"
    r"\b(sandbox|container|pod)\b(?![./'\"`\\])(?!\s+/)"
    r"(?:(?!\b(?:file|path|directory|dir)\b).){0,40}"
    r"\b(not found|does not exist|missing|terminated|deleted|gone|stopped|expired)\b"
    r"|\b(no such|cannot find|could not find|unknown)\s+"
    r"(sandbox|container|pod)\b(?![./'\"`\\])"
    r"(?!\s+(?:file|path|directory|dir)\b)"
    r"|\b(object_id|from_id)\b.{0,40}\b"
    r"(not found|does not exist|missing|terminated|deleted|gone|stopped|expired)\b"
    r"|\b(sb|ta)-[a-z0-9]{4,}\b.{0,30}\b"
    r"(not found|does not exist|missing|terminated|deleted|gone|stopped|expired)\b"
)


def _extract_provider_message(
    exc: BaseException, *, max_length: int = _MAX_PROVIDER_MESSAGE_LENGTH
) -> str | None:
    """Return a bounded, non-empty string from a provider exception."""
    text = str(exc).strip()
    if not text:
        return None
    if len(text) > max_length:
        return text[: max_length - 3].rstrip() + "..."
    return text


def _append_provider_message(summary: str, provider_message: str | None) -> str:
    """Append ``provider_message`` to ``summary`` unless already present."""
    if not provider_message:
        return summary
    needle = (
        provider_message[:-3]
        if provider_message.endswith("...")
        else provider_message
    )
    if needle and needle in summary:
        return summary
    return f"{summary.rstrip('.')}: {provider_message}"


def _is_missing_sandbox_message(lower_text: str) -> bool:
    """Return True when a lowercased error message refers to a missing sandbox."""
    return bool(_MISSING_SANDBOX_RE.search(lower_text))


def _sandbox_ended_error(
    backend: str,
    op: str,
    sandbox_id: str | None,
    end_info: Any,
) -> SandboxCreationError:
    """Build a fail-fast ``SandboxCreationError`` from a ``SandboxEnd`` report."""
    status = getattr(end_info, "status", None) or "unknown"
    exit_code = getattr(end_info, "exit_code", None)
    message = (getattr(end_info, "message", None) or "").strip()
    oom_suspected = bool(getattr(end_info, "oom_suspected", False))
    context: dict[str, Any] = {
        "end_status": status,
        "exit_code": exit_code,
        "oom_suspected": oom_suspected,
    }
    if sandbox_id is not None:
        context["sandbox_id"] = sandbox_id
    if message:
        context["end_message"] = message
    label = f" {sandbox_id!r}" if sandbox_id is not None else ""
    parts = [f"status={status}"]
    if exit_code is not None:
        parts.append(f"exit_code={exit_code}")
    if oom_suspected:
        parts.append("oom_suspected=True")
    detail = ", ".join(parts)
    if message:
        summary = (
            f"Sandbox{label} on '{backend}' ended before becoming ready "
            f"({detail}): {message}"
        )
    else:
        summary = (
            f"Sandbox{label} on '{backend}' ended before becoming ready "
            f"({detail})"
        )
    return SandboxCreationError(
        summary,
        backend=backend,
        op=op,
        outcome=ErrorOutcome.FAILED,
        retryable=False,
        context=context,
        provider_message=message or None,
    )
