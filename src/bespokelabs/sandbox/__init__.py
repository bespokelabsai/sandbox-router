"""bespokelabs-sandbox - OpenRouter for Sandboxes.

Unified Python API for cloud sandbox providers.
Supports Local, Safehouse, Docker, Ray, Daytona, Tensorlake, Modal, RunPod,
E2B, boxd, and Maritime as interchangeable backends, plus detached jobs on Google Cloud Batch.

Usage:
    from bespokelabs.sandbox import Sandbox

    with Sandbox("safehouse") as sb:
        result = sb.execute_code('print("hello")')
        print(result.stdout)
"""

from bespokelabs.sandbox import telemetry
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
from bespokelabs.sandbox.aio import AsyncSandbox, AsyncSandboxClient
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    CommandFailedError,
    ErrorCode,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxTimeoutError,
    WorkspaceError,
)
from bespokelabs.sandbox.presets import SandboxPreset
from bespokelabs.sandbox.protocols import SandboxControl
from bespokelabs.sandbox.remote import (
    RemoteAgentRunResult,
    RemoteSandbox,
    RemoteSandboxClient,
    RemoteSandboxError,
    RemoteSandboxResult,
)
from bespokelabs.sandbox.remote_jobs import (
    RemoteJobClient,
    RemoteJobError,
    RemoteJobResult,
    RemoteJobStatus,
    RemoteJobTaskFailure,
    RemoteJobTasks,
)
from bespokelabs.sandbox.sandbox import Sandbox, SandboxClient, json_schema
from bespokelabs.sandbox.types import (
    AgentRunResult,
    AppListing,
    AppStopResult,
    ExposedPort,
    ExternalFunctions,
    FileInfo,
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

__all__ = [
    "telemetry",
    "Sandbox",
    "SandboxClient",
    "RemoteAgentRunResult",
    "RemoteJobClient",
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
    "NetworkPolicy",
    "SandboxResult",
    "SandboxListing",
    "AppListing",
    "AppStopResult",
    "SandboxControl",
    "SandboxEnd",
    "SandboxSessionState",
    "FileInfo",
    "SnapshotInfo",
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
    "SandboxConnectionError",
    "SandboxAuthenticationError",
    "SandboxNotFoundError",
    "BackendNotInstalledError",
    "FeatureNotSupportedError",
    "WorkspaceError",
    "ErrorCode",
    "ErrorOutcome",
    "json_schema",
]
