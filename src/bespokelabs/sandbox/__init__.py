"""bespokelabs-sandbox - OpenRouter for Sandboxes.

Unified Python API for cloud sandbox providers.
Supports Local, Safehouse, Docker, Ray, Daytona, Tensorlake, Modal, RunPod,
E2B, boxd, Maritime, and Kubernetes as interchangeable backends, plus detached jobs on
Google Cloud Batch.

Usage:
    from bespokelabs.sandbox import Sandbox

    with Sandbox("safehouse") as sb:
        result = sb.execute_code('print("hello")')
        print(result.stdout)
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

from bespokelabs.sandbox import telemetry
from bespokelabs.sandbox._metrics import set_metrics_sink
from bespokelabs.sandbox._transfer import build_files_map
from bespokelabs.sandbox.agents import (
    AgentCapability,
    AgentContext,
    AgentInputMode,
    AgentPlacement,
    AgentSession,
    AgentSpec,
    InsideAgentSpec,
    OutsideAgentSpec,
)
from bespokelabs.sandbox.aio import (
    AsyncJobClient,
    AsyncRemoteJob,
    AsyncRemoteSandbox,
    AsyncRemoteSandboxClient,
    AsyncSandbox,
    AsyncSandboxClient,
)
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    CommandFailedError,
    ErrorCode,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxCapacityError,
    SandboxConfigurationError,
    SandboxConflictError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
    SandboxPermissionDeniedError,
    SandboxQuotaError,
    SandboxRateLimitError,
    SandboxTimeoutError,
    TokenSourceError,
    WorkspaceError,
)
from bespokelabs.sandbox.presets import SandboxPreset
from bespokelabs.sandbox.remote import (
    RemoteAgentRunResult,
    RemoteSandbox,
    RemoteSandboxClient,
    RemoteSandboxError,
    RemoteSandboxResult,
)
from bespokelabs.sandbox.remote_jobs import (
    JobClient,
    RemoteJob,
    RemoteJobError,
    RemoteJobResult,
    RemoteJobStatus,
    RemoteJobTaskFailure,
    RemoteJobTasks,
)
from bespokelabs.sandbox.sandbox import Sandbox, SandboxClient, json_schema
from bespokelabs.sandbox.token_source import (
    AsyncTokenSource,
    CreateApprovalRequest,
    Token,
    TokenSource,
)
from bespokelabs.sandbox.types import (
    AgentRunResult,
    AppListing,
    AppStopResult,
    BackendCapabilities,
    DestroyResult,
    ExposedPort,
    ExternalFunctions,
    FileInfo,
    ImageBuildSpec,
    ImageInfo,
    ImagePullSecret,
    JobSpec,
    JobState,
    JobStatus,
    NetworkPolicy,
    SandboxConfig,
    SandboxEnd,
    SandboxListing,
    SandboxResult,
    SandboxSessionState,
    SnapshotInfo,
    Usage,
)
from bespokelabs.sandbox.workspace import (
    File,
    GitRepo,
    LocalDir,
    LocalFile,
    Manifest,
    WorkspaceEntry,
)

try:
    __version__ = _pkg_version("bespokelabs-sandbox")
except PackageNotFoundError:
    __version__ = "0.9.0"

__all__ = [
    "__version__",
    "set_metrics_sink",
    "telemetry",
    "Sandbox",
    "SandboxClient",
    "RemoteAgentRunResult",
    "JobClient",
    "RemoteJob",
    "RemoteJobError",
    "RemoteJobResult",
    "RemoteJobStatus",
    "RemoteJobTaskFailure",
    "RemoteJobTasks",
    "RemoteSandbox",
    "RemoteSandboxClient",
    "RemoteSandboxError",
    "RemoteSandboxResult",
    "AsyncSandbox",
    "AsyncSandboxClient",
    "AsyncRemoteSandbox",
    "AsyncRemoteSandboxClient",
    "AsyncJobClient",
    "AsyncRemoteJob",
    "AgentSpec",
    "AgentSession",
    "AgentContext",
    "InsideAgentSpec",
    "OutsideAgentSpec",
    "AgentPlacement",
    "AgentCapability",
    "AgentInputMode",
    "SandboxPreset",
    "SandboxConfig",
    "BackendCapabilities",
    "NetworkPolicy",
    "SandboxResult",
    "SandboxEnd",
    "SandboxListing",
    "AppListing",
    "AppStopResult",
    "DestroyResult",
    "SandboxSessionState",
    "FileInfo",
    "SnapshotInfo",
    "ImageInfo",
    "ImagePullSecret",
    "ImageBuildSpec",
    "ExposedPort",
    "ExternalFunctions",
    "Usage",
    "AgentRunResult",
    "JobSpec",
    "JobState",
    "JobStatus",
    "build_files_map",
    "Manifest",
    "WorkspaceEntry",
    "File",
    "LocalFile",
    "LocalDir",
    "GitRepo",
    "SandboxError",
    "SandboxConfigurationError",
    "SandboxCreationError",
    "SandboxExecutionError",
    "CommandFailedError",
    "SandboxTimeoutError",
    "TokenSourceError",
    "Token",
    "TokenSource",
    "AsyncTokenSource",
    "CreateApprovalRequest",
    "SandboxConnectionError",
    "SandboxAuthenticationError",
    "SandboxNotFoundError",
    "SandboxPathNotFoundError",
    "SandboxPermissionDeniedError",
    "SandboxConflictError",
    "SandboxQuotaError",
    "SandboxRateLimitError",
    "SandboxCapacityError",
    "BackendNotInstalledError",
    "FeatureNotSupportedError",
    "WorkspaceError",
    "ErrorCode",
    "ErrorOutcome",
    "json_schema",
]
