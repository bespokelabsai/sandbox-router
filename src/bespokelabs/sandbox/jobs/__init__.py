"""Jobs Service (/v1/jobs) — detached batch jobs under the Control Plane.

Sibling workload service to ``bespokelabs.sandbox.sandboxes`` (``/v1/sandboxes``),
sharing ``bespokelabs.sandbox.authority`` and ``bespokelabs.sandbox.common``.
"""

from bespokelabs.sandbox.jobs.service import HostedJobService, JobService

__all__ = [
    "HostedJobService",
    "JobService",
]
