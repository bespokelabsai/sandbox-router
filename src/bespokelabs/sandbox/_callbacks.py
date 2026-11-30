"""Execution-scoped synchronous host callbacks (never a host-code evaluator)."""

from __future__ import annotations

import inspect
import keyword
import threading
from collections.abc import Callable
from typing import Any

from bespokelabs.sandbox.exceptions import SandboxConfigurationError
from bespokelabs.sandbox.types import ExternalFunctions


class CallbackScope:
    """Snapshot registration and allow revocation without waiting on a callback.

    Wrappers retain only this scope and a name. Closing releases registrations;
    a callback already acquired by a worker is allowed to finish.
    """

    def __init__(self, functions: ExternalFunctions) -> None:
        self._lock = threading.Lock()
        self._functions = dict(functions)
        for name, function in self._functions.items():
            if (
                not isinstance(name, str)
                or not name.isidentifier()
                or keyword.iskeyword(name)
                or not callable(function)
            ):
                raise SandboxConfigurationError(
                    "external_functions must map Python identifiers to callables",
                    backend="monty",
                    op="exec",
                )
            if inspect.iscoroutinefunction(
                function
            ) or inspect.iscoroutinefunction(
                # Inspect async call methods, not whether the object is callable.
                getattr(function, "__call__", None)  # noqa: B004
            ):
                raise SandboxConfigurationError(
                    "external_functions requires synchronous callbacks; "
                    "async callbacks are not supported, including on AsyncSandbox",
                    backend="monty",
                    op="exec",
                )
        self.functions = {name: self._wrap(name) for name in self._functions}

    def _wrap(self, name: str) -> Callable[..., Any]:
        def call(*args: Any, **kwargs: Any) -> Any:
            with self._lock:
                function = self._functions.get(name)
            if function is None:
                raise RuntimeError("Host callback registration has expired")
            result = function(*args, **kwargs)
            if inspect.isawaitable(result):
                # A decorated or ordinary function can hide an async result.
                # Close native coroutines so rejection emits no unawaited warning.
                if inspect.iscoroutine(result):
                    result.close()
                raise TypeError("Host callbacks must not return awaitables")
            return result

        return call

    def close(self) -> None:
        with self._lock:
            self._functions.clear()
        self.functions.clear()
