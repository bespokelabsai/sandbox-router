"""Offline unit tests for the control-plane multi-cloud backend router."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from decimal import Decimal

import pytest

from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxNotFoundError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.sandboxes.errors import PolicyDeniedError
from bespokelabs.sandbox.sandboxes.router import (
    BackendCandidate,
    BackendRouter,
    FailoverAttempt,
    NoEligibleBackendError,
    PlacementDecision,
    PlacementRequest,
    default_backend_profiles,
    is_retryable_placement_error,
)


def _candidate(
    backend: str,
    *,
    healthy: bool = True,
    hourly_rate_usd: str = "0.05",
    capabilities: dict | None = None,
    supported_gpus: frozenset[str] = frozenset(),
    priority: int = 0,
    vcpu_hourly_rate_usd: str | None = None,
    ram_gib_hourly_rate_usd: str | None = None,
) -> BackendCandidate:
    base_caps = {
        "sessions": True,
        "commands": True,
        "dockerfile": False,
        "expose_port": True,
        "suspend_wake": False,
        "snapshots": False,
        "network_modes": frozenset({"public"}),
    }
    if capabilities:
        base_caps.update(capabilities)
    return BackendCandidate(
        backend=backend,
        healthy=healthy,
        hourly_rate_usd=Decimal(hourly_rate_usd),
        capabilities=base_caps,
        supported_gpus=supported_gpus,
        priority=priority,
        vcpu_hourly_rate_usd=(
            Decimal(vcpu_hourly_rate_usd)
            if vcpu_hourly_rate_usd is not None
            else None
        ),
        ram_gib_hourly_rate_usd=(
            Decimal(ram_gib_hourly_rate_usd)
            if ram_gib_hourly_rate_usd is not None
            else None
        ),
    )


class TestDataModels:

    def test_placement_request_is_immutable_and_normalizes(self) -> None:
        req = PlacementRequest(
            network_mode=" AllowList ",
            strategy=" Cost ",
            preferred_backends=(" Modal ", "daytona", "modal"),
            excluded_backends=(" E2B ", "e2b"),
            gpu_class=" H100 ",
            gpu_count=1,
        )
        assert req.network_mode == "allowlist"
        assert req.strategy == "cost"
        assert req.preferred_backends == ("modal", "daytona")
        assert req.excluded_backends == ("e2b",)
        assert req.gpu_class == "H100"
        with pytest.raises(FrozenInstanceError):
            req.cpu = 2.0  # type: ignore[misc]

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"cpu": 0},
            {"cpu": -1.0},
            {"memory_mb": 0},
            {"disk_mb": 0},
            {"gpu_count": -1},
            {"network_mode": "vpn"},
            {"strategy": "random"},
        ],
    )
    def test_placement_request_validation(self, kwargs: dict) -> None:
        with pytest.raises(ValueError):
            PlacementRequest(**kwargs)

    def test_backend_candidate_estimate_hourly_rate(self) -> None:
        flat = _candidate("flat", hourly_rate_usd="0.12")
        assert flat.estimate_hourly_rate(cpu=4.0, memory_mb=8192) == Decimal(
            "0.12"
        )

        scaled = _candidate(
            "scaled",
            hourly_rate_usd="0.06",
            vcpu_hourly_rate_usd="0.04",
            ram_gib_hourly_rate_usd="0.02",
        )
        assert scaled.estimate_hourly_rate(cpu=2.0, memory_mb=4096) == Decimal(
            "0.16"
        )

    def test_no_eligible_backend_error_payload(self) -> None:
        err = NoEligibleBackendError(
            {"modal": "unhealthy", "daytona": "unsupported_gpu:H100"}
        )
        payload = err.payload()
        assert payload["code"] == "no_eligible_backend"
        assert payload["retryable"] is False
        assert payload["rejected"] == {
            "daytona": "unsupported_gpu:H100",
            "modal": "unhealthy",
        }
        assert "daytona: unsupported_gpu:H100" in str(err)
        assert "modal: unhealthy" in str(err)


class TestDefaultBackendProfiles:

    def test_covers_all_registered_backends_with_pricing_and_caps(self) -> None:
        profiles = default_backend_profiles()
        assert set(profiles) == set(BACKENDS)

        assert profiles["gcp_batch"].capabilities["sessions"] is False
        assert profiles["monty"].capabilities["commands"] is False
        assert profiles["monty"].capabilities["network_modes"] == frozenset(
            {"none"}
        )
        assert profiles["tensorlake"].capabilities["suspend_wake"] is True
        assert profiles["tensorlake"].capabilities["snapshots"] is True
        assert profiles["modal"].capabilities["dockerfile"] is True
        assert profiles["modal"].capabilities["snapshots"] is True
        assert "allowlist" in profiles["modal"].capabilities["network_modes"]
        assert "H100" in profiles["modal"].supported_gpus
        assert "H100" in profiles["runpod"].supported_gpus
        assert "H100" in profiles["tensorlake"].supported_gpus
        assert profiles["daytona"].supported_gpus == frozenset()
        assert profiles["daytona"].capabilities["dockerfile"] is True
        assert profiles["daytona"].capabilities["snapshots"] is False

        # Pricing loaded from bundled pricing.json
        assert profiles["daytona"].hourly_rate_usd == Decimal("0.054")
        assert profiles["modal"].hourly_rate_usd == Decimal("0.0568")
        assert profiles["e2b"].hourly_rate_usd == Decimal("0.083")
        assert profiles["local"].hourly_rate_usd == Decimal("0.0")


class TestFiltering:

    def test_allowlist_org_allowlist_and_exclusions(self) -> None:
        router = BackendRouter(
            {
                "a": _candidate("a", hourly_rate_usd="0.01"),
                "b": _candidate("b", hourly_rate_usd="0.02"),
                "c": _candidate("c", hourly_rate_usd="0.03"),
                "d": _candidate("d", hourly_rate_usd="0.04"),
            }
        )
        decision = router.select(
            PlacementRequest(excluded_backends=("c",)),
            allowed_backends={"b", "c", "d"},
            org_allowed_backends={"c", "d"},
        )
        assert decision.selected_backend == "d"
        assert decision.fallback_backends == ()
        assert decision.rejected == {
            "a": "not_allowed",
            "b": "not_allowed",
            "c": "excluded",
        }

    def test_capability_filters_and_rejection_reasons(self) -> None:
        router = BackendRouter(
            {
                "job_only": _candidate(
                    "job_only", capabilities={"sessions": False}
                ),
                "no_cmd": _candidate(
                    "no_cmd", capabilities={"commands": False}
                ),
                "no_docker": _candidate(
                    "no_docker", capabilities={"dockerfile": False}
                ),
                "no_port": _candidate(
                    "no_port",
                    capabilities={"dockerfile": True, "expose_port": False},
                ),
                "no_suspend": _candidate(
                    "no_suspend",
                    capabilities={
                        "dockerfile": True,
                        "expose_port": True,
                        "suspend_wake": False,
                    },
                ),
                "no_snap": _candidate(
                    "no_snap",
                    capabilities={
                        "dockerfile": True,
                        "expose_port": True,
                        "suspend_wake": True,
                        "snapshots": False,
                    },
                ),
                "no_allowlist": _candidate(
                    "no_allowlist",
                    capabilities={
                        "dockerfile": True,
                        "expose_port": True,
                        "suspend_wake": True,
                        "snapshots": True,
                        "network_modes": frozenset({"public", "none"}),
                    },
                ),
                "full": _candidate(
                    "full",
                    capabilities={
                        "dockerfile": True,
                        "expose_port": True,
                        "suspend_wake": True,
                        "snapshots": True,
                        "network_modes": frozenset(
                            {"public", "none", "allowlist"}
                        ),
                    },
                ),
            }
        )
        req = PlacementRequest(
            requires_commands=True,
            requires_dockerfile=True,
            requires_expose_port=True,
            requires_suspend_wake=True,
            requires_snapshots=True,
            network_mode="allowlist",
        )
        decision = router.select(req, allowed_backends=router.profiles.keys())
        assert decision.selected_backend == "full"
        assert decision.rejected == {
            "job_only": "missing_capability:sessions",
            "no_cmd": "missing_capability:commands",
            "no_docker": "missing_capability:dockerfile",
            "no_port": "missing_capability:expose_port",
            "no_suspend": "missing_capability:suspend_wake",
            "no_snap": "missing_capability:snapshots",
            "no_allowlist": "unsupported_network_mode:allowlist",
        }

    def test_gpu_matching_exact_case_insensitive_suffix_wildcard_and_any(
        self,
    ) -> None:
        router = BackendRouter(
            {
                "cpu_only": _candidate("cpu_only", hourly_rate_usd="0.01"),
                "t4_only": _candidate(
                    "t4_only",
                    hourly_rate_usd="0.02",
                    supported_gpus=frozenset({"T4"}),
                ),
                "h100_cloud": _candidate(
                    "h100_cloud",
                    hourly_rate_usd="0.05",
                    supported_gpus=frozenset({"H100", "A100"}),
                ),
                "wildcard": _candidate(
                    "wildcard",
                    hourly_rate_usd="0.09",
                    supported_gpus=frozenset({"*"}),
                ),
            }
        )
        all_backends = set(router.profiles)

        # Case-insensitive + count suffix match
        decision = router.select(
            PlacementRequest(gpu_class="h100:2", gpu_count=2, strategy="cost"),
            allowed_backends=all_backends,
        )
        assert decision.selected_backend == "h100_cloud"
        assert decision.fallback_backends == ("wildcard",)
        assert decision.rejected == {
            "cpu_only": "unsupported_gpu:h100:2",
            "t4_only": "unsupported_gpu:h100:2",
        }

        # gpu_count > 0 without gpu_class requires any GPU support
        decision_any = router.select(
            PlacementRequest(gpu_count=1, strategy="cost"),
            allowed_backends=all_backends,
        )
        assert decision_any.ordered_backends == (
            "t4_only",
            "h100_cloud",
            "wildcard",
        )
        assert decision_any.rejected == {"cpu_only": "unsupported_gpu:any"}

    def test_health_unhealthy_rejected_and_degraded_penalized(self) -> None:
        router = BackendRouter(
            {
                "static_bad": _candidate(
                    "static_bad", healthy=False, hourly_rate_usd="0.001"
                ),
                "runtime_unhealthy": _candidate(
                    "runtime_unhealthy", hourly_rate_usd="0.001"
                ),
                "unconfigured": _candidate(
                    "unconfigured", hourly_rate_usd="0.001"
                ),
                "degraded_cheap": _candidate(
                    "degraded_cheap", hourly_rate_usd="0.001", priority=100
                ),
                "unchecked_mid": _candidate(
                    "unchecked_mid", hourly_rate_usd="0.05"
                ),
                "healthy_pricy": _candidate(
                    "healthy_pricy", hourly_rate_usd="0.10"
                ),
            }
        )
        health = {
            "runtime_unhealthy": "unhealthy",
            "unconfigured": "unconfigured",
            "degraded_cheap": "degraded",
            "unchecked_mid": "unchecked",
            "healthy_pricy": "healthy",
        }

        expected_orders = {
            "cost": ("unchecked_mid", "healthy_pricy", "degraded_cheap"),
            "preference": ("healthy_pricy", "unchecked_mid", "degraded_cheap"),
            "balanced": ("healthy_pricy", "unchecked_mid", "degraded_cheap"),
        }
        for strategy, expected in expected_orders.items():
            decision = router.select(
                PlacementRequest(
                    preferred_backends=("degraded_cheap", "healthy_pricy"),
                    strategy=strategy,  # type: ignore[arg-type]
                ),
                allowed_backends=router.profiles.keys(),
                health_by_backend=health,
            )
            # Degraded is ALWAYS last, behind both healthy and unchecked.
            assert decision.ordered_backends == expected
            assert decision.rejected == {
                "static_bad": "unhealthy",
                "runtime_unhealthy": "unhealthy",
                "unconfigured": "unhealthy",
            }

    def test_no_eligible_backend_raises_with_all_reasons(self) -> None:
        router = BackendRouter(
            {
                "modal": _candidate("modal", supported_gpus=frozenset({"T4"})),
                "daytona": _candidate("daytona"),
            }
        )
        with pytest.raises(NoEligibleBackendError) as exc_info:
            router.select(
                PlacementRequest(gpu_class="B200"),
                allowed_backends={"modal", "daytona"},
                health_by_backend={"daytona": "unhealthy"},
            )
        assert exc_info.value.rejected == {
            "daytona": "unhealthy",
            "modal": "unsupported_gpu:B200",
        }


class TestStrategiesAndDeterminism:

    def test_cost_strategy_orders_by_estimated_hourly_rate(self) -> None:
        router = BackendRouter(
            {
                "cpu_heavy_cheap": _candidate(
                    "cpu_heavy_cheap",
                    vcpu_hourly_rate_usd="0.01",
                    ram_gib_hourly_rate_usd="0.05",
                ),
                "ram_heavy_cheap": _candidate(
                    "ram_heavy_cheap",
                    vcpu_hourly_rate_usd="0.05",
                    ram_gib_hourly_rate_usd="0.01",
                ),
            }
        )
        # 8 vCPU, 1 GiB RAM -> cpu_heavy_cheap is $0.13/hr vs $0.41/hr
        d1 = router.select(
            PlacementRequest(cpu=8.0, memory_mb=1024, strategy="cost"),
            allowed_backends={"cpu_heavy_cheap", "ram_heavy_cheap"},
        )
        assert d1.ordered_backends == ("cpu_heavy_cheap", "ram_heavy_cheap")

        # 1 vCPU, 8 GiB RAM -> ram_heavy_cheap is $0.13/hr vs $0.41/hr
        d2 = router.select(
            PlacementRequest(cpu=1.0, memory_mb=8192, strategy="cost"),
            allowed_backends={"cpu_heavy_cheap", "ram_heavy_cheap"},
        )
        assert d2.ordered_backends == ("ram_heavy_cheap", "cpu_heavy_cheap")

    def test_preference_strategy_respects_order_then_priority_then_cost(
        self,
    ) -> None:
        router = BackendRouter(
            {
                "a": _candidate("a", hourly_rate_usd="0.50", priority=1),
                "b": _candidate("b", hourly_rate_usd="0.01", priority=10),
                "c": _candidate("c", hourly_rate_usd="0.02", priority=5),
                "d": _candidate("d", hourly_rate_usd="0.01", priority=5),
            }
        )
        decision = router.select(
            PlacementRequest(preferred_backends=("a",), strategy="preference"),
            allowed_backends={"a", "b", "c", "d"},
        )
        assert decision.ordered_backends == ("a", "b", "d", "c")

    def test_balanced_strategy_combines_preference_and_cost(self) -> None:
        router = BackendRouter(
            {
                "pref1_expensive": _candidate(
                    "pref1_expensive", hourly_rate_usd="0.50"
                ),
                "pref2_cheap": _candidate(
                    "pref2_cheap", hourly_rate_usd="0.01"
                ),
                "other_cheap": _candidate(
                    "other_cheap", hourly_rate_usd="0.01"
                ),
                "other_expensive": _candidate(
                    "other_expensive", hourly_rate_usd="0.50"
                ),
            }
        )
        req = PlacementRequest(
            preferred_backends=("pref1_expensive", "pref2_cheap"),
            strategy="balanced",
        )
        decision = router.select(req, allowed_backends=router.profiles.keys())
        # pref2_cheap beats pref1_expensive because 50x cheaper, and both beat
        # non-preferred candidates.
        assert decision.ordered_backends == (
            "pref2_cheap",
            "pref1_expensive",
            "other_cheap",
            "other_expensive",
        )

    def test_deterministic_tie_breaking_independent_of_insertion_order(
        self,
    ) -> None:
        profiles_a = {
            "zeta": _candidate("zeta", hourly_rate_usd="0.05"),
            "alpha": _candidate("alpha", hourly_rate_usd="0.05"),
            "beta": _candidate("beta", hourly_rate_usd="0.05"),
        }
        profiles_b = {
            "beta": _candidate("beta", hourly_rate_usd="0.05"),
            "zeta": _candidate("zeta", hourly_rate_usd="0.05"),
            "alpha": _candidate("alpha", hourly_rate_usd="0.05"),
        }
        for strategy in ("cost", "preference", "balanced"):
            req = PlacementRequest(strategy=strategy)  # type: ignore[arg-type]
            d_a = BackendRouter(profiles_a).select(
                req, allowed_backends={"zeta", "alpha", "beta"}
            )
            d_b = BackendRouter(profiles_b).select(
                req, allowed_backends={"beta", "zeta", "alpha"}
            )
            assert d_a == d_b
            assert d_a.ordered_backends == ("alpha", "beta", "zeta")


class TestFailover:

    @pytest.mark.parametrize(
        "exc",
        [
            SandboxCreationError(
                "quota exceeded", retryable=True, outcome=ErrorOutcome.FAILED
            ),
            SandboxCreationError(
                "insufficient GPU capacity in region",
                retryable=False,
                outcome=ErrorOutcome.FAILED,
            ),
            SandboxCreationError(
                "request rejected",
                context={"provider_status": 429},
                outcome=ErrorOutcome.FAILED,
            ),
            SandboxCreationError(
                "service unavailable",
                context={"provider_status": 503},
                outcome=ErrorOutcome.FAILED,
            ),
            SandboxCreationError(
                "throttled",
                context={"provider_code": "RESOURCE_EXHAUSTED"},
                outcome=ErrorOutcome.FAILED,
            ),
            SandboxTimeoutError(
                "timed out connecting", outcome=ErrorOutcome.FAILED
            ),
            SandboxConnectionError(
                "connection reset", outcome=ErrorOutcome.FAILED
            ),
        ],
    )
    def test_retryable_placement_errors_trigger_failover(
        self, exc: Exception
    ) -> None:
        assert is_retryable_placement_error(exc) is True

    @pytest.mark.parametrize(
        "exc",
        [
            # Ambiguous outcome MUST NEVER fail over even if retryable=True
            SandboxCreationError(
                "quota exceeded", retryable=True, outcome=ErrorOutcome.UNKNOWN
            ),
            SandboxTimeoutError(
                "create timed out", outcome=ErrorOutcome.UNKNOWN
            ),
            SandboxConnectionError(
                "socket dropped after POST", outcome=ErrorOutcome.UNKNOWN
            ),
            # Auth / config / validation / feature errors MUST NEVER fail over
            SandboxAuthenticationError(
                "invalid api key", outcome=ErrorOutcome.FAILED
            ),
            SandboxConfigurationError(
                "invalid image", outcome=ErrorOutcome.FAILED
            ),
            FeatureNotSupportedError(
                "gpu not supported", outcome=ErrorOutcome.FAILED
            ),
            SandboxNotFoundError(
                "snapshot not found", outcome=ErrorOutcome.FAILED
            ),
            BackendNotInstalledError(
                "sdk missing", outcome=ErrorOutcome.FAILED
            ),
            SandboxCreationError(
                "invalid dockerfile syntax",
                retryable=False,
                outcome=ErrorOutcome.FAILED,
            ),
            PolicyDeniedError("denied", policy="allowed_backends"),
            ValueError("bad argument"),
            RuntimeError("unexpected provider crash"),
        ],
    )
    def test_non_retryable_and_unknown_outcome_errors_do_not_failover(
        self, exc: Exception
    ) -> None:
        assert is_retryable_placement_error(exc) is False

    def test_execute_with_failover_succeeds_on_fallback_and_records_attempts(
        self,
    ) -> None:
        router = BackendRouter()
        decision = PlacementDecision(
            selected_backend="modal",
            fallback_backends=("daytona", "e2b"),
            rejected={},
            strategy="balanced",
        )
        attempts: list[FailoverAttempt] = []
        callback_log: list[FailoverAttempt] = []

        def provision(backend: str) -> str:
            if backend == "modal":
                raise SandboxCreationError(
                    "GPU capacity exhausted",
                    backend="modal",
                    outcome=ErrorOutcome.FAILED,
                )
            if backend == "daytona":
                raise SandboxCreationError(
                    "HTTP 429 rate limited",
                    backend="daytona",
                    context={"provider_status": 429},
                    outcome=ErrorOutcome.FAILED,
                )
            return f"sandbox-on-{backend}"

        chosen, result = router.execute_with_failover(
            decision,
            provision,
            attempts=attempts,
            on_attempt=callback_log.append,
        )
        assert chosen == "e2b"
        assert result == "sandbox-on-e2b"
        assert attempts == callback_log
        assert len(attempts) == 3
        assert attempts[0].backend == "modal"
        assert attempts[0].succeeded is False
        assert attempts[0].failover_triggered is True
        assert attempts[1].backend == "daytona"
        assert attempts[1].succeeded is False
        assert attempts[1].failover_triggered is True
        assert attempts[2].backend == "e2b"
        assert attempts[2].succeeded is True
        assert attempts[2].failover_triggered is False

    def test_execute_with_failover_stops_immediately_on_unknown_outcome(
        self,
    ) -> None:
        router = BackendRouter()
        decision = PlacementDecision(
            selected_backend="modal",
            fallback_backends=("daytona",),
            rejected={},
            strategy="balanced",
        )
        called: list[str] = []
        attempts: list[FailoverAttempt] = []

        def provision(backend: str) -> str:
            called.append(backend)
            raise SandboxTimeoutError(
                "create timed out after request sent",
                backend=backend,
                outcome=ErrorOutcome.UNKNOWN,
            )

        with pytest.raises(SandboxTimeoutError):
            router.execute_with_failover(decision, provision, attempts=attempts)

        assert called == ["modal"]
        assert len(attempts) == 1
        assert attempts[0].backend == "modal"
        assert attempts[0].succeeded is False
        assert attempts[0].failover_triggered is False

    def test_execute_with_failover_stops_immediately_on_auth_or_config_error(
        self,
    ) -> None:
        router = BackendRouter()
        decision = PlacementDecision(
            selected_backend="modal",
            fallback_backends=("daytona",),
            rejected={},
            strategy="balanced",
        )
        called: list[str] = []

        def provision(backend: str) -> str:
            called.append(backend)
            raise SandboxAuthenticationError(
                "invalid token", backend=backend, outcome=ErrorOutcome.FAILED
            )

        with pytest.raises(SandboxAuthenticationError):
            router.execute_with_failover(decision, provision)
        assert called == ["modal"]

    def test_execute_with_failover_reraises_last_error_when_exhausted(
        self,
    ) -> None:
        router = BackendRouter()
        decision = PlacementDecision(
            selected_backend="modal",
            fallback_backends=("daytona",),
            rejected={},
            strategy="balanced",
        )
        attempts: list[FailoverAttempt] = []

        def provision(backend: str) -> str:
            raise SandboxCreationError(
                f"{backend} quota exceeded",
                backend=backend,
                retryable=True,
                outcome=ErrorOutcome.FAILED,
            )

        with pytest.raises(SandboxCreationError) as exc_info:
            router.execute_with_failover(decision, provision, attempts=attempts)

        assert exc_info.value.backend == "daytona"
        assert [a.backend for a in attempts] == ["modal", "daytona"]
        assert attempts[0].failover_triggered is True
        assert attempts[1].failover_triggered is False

    def test_execute_with_failover_custom_predicate(self) -> None:
        router = BackendRouter()
        decision = PlacementDecision(
            selected_backend="a",
            fallback_backends=("b",),
            rejected={},
            strategy="cost",
        )

        def provision(backend: str) -> str:
            if backend == "a":
                raise RuntimeError("custom transient")
            return "ok"

        chosen, result = router.execute_with_failover(
            decision,
            provision,
            is_failover_error=lambda exc: isinstance(exc, RuntimeError),
        )
        assert (chosen, result) == ("b", "ok")


class TestRouterServiceIntegration:

    def test_disk_mb_only_allows_disk_honoring_backends(
        self,
    ) -> None:
        profiles = default_backend_profiles()
        disk_capable = {
            name
            for name, candidate in profiles.items()
            if candidate.capabilities.get("disk") is True
        }
        assert disk_capable == {
            "daytona",
            "runpod",
            "tensorlake",
            "kubernetes",
            "phron",
        }

        router = BackendRouter()
        decision = router.select(
            PlacementRequest(
                network_mode="none",
                disk_mb=512,
                strategy="cost",
            ),
            allowed_backends=("monty", "docker", "modal", "daytona"),
        )
        assert decision.selected_backend == "daytona"
        assert decision.rejected["monty"] == "missing_capability:disk"
        assert decision.rejected["docker"] == "missing_capability:disk"
        assert decision.rejected["modal"] == "missing_capability:disk"

    @pytest.mark.parametrize(
        ("gpu_id", "allowed", "expected"),
        [
            ("NVIDIA H100 80GB HBM3", ("modal", "docker"), "modal"),
            ("NVIDIA H100 80GB HBM3:2", ("runpod", "docker"), "runpod"),
            ("nvidia-tesla-t4", ("tensorlake", "docker"), "tensorlake"),
            ("NVIDIA A100 80GB PCIe", ("runpod", "docker"), "runpod"),
            (
                "NVIDIA A100-SXM4-40GB",
                ("modal", "runpod", "tensorlake"),
                "modal",
            ),
            ("NVIDIA GeForce RTX 4090", ("runpod", "modal"), "runpod"),
            ("nvidia-l4", ("modal", "docker"), "modal"),
            ("NVIDIA A10", ("tensorlake", "modal"), "tensorlake"),
        ],
    )
    def test_provider_specific_gpu_id_normalization(
        self, gpu_id: str, allowed: tuple[str, ...], expected: str
    ) -> None:
        router = BackendRouter()
        decision = router.select(
            PlacementRequest(gpu_class=gpu_id, gpu_count=1, strategy="cost"),
            allowed_backends=allowed,
        )
        assert decision.selected_backend == expected

    def test_allowlist_domains_rejects_kubernetes_while_cidrs_allow_it(
        self,
    ) -> None:
        router = BackendRouter()
        domain_decision = router.select(
            PlacementRequest(
                network_mode="allowlist",
                network_domains=("api.openai.com",),
                strategy="preference",
                preferred_backends=("kubernetes", "modal"),
            ),
            allowed_backends=("kubernetes", "modal"),
        )
        assert domain_decision.selected_backend == "modal"
        assert (
            domain_decision.rejected["kubernetes"]
            == "unsupported_network_allowlist:domains"
        )

        cidr_decision = router.select(
            PlacementRequest(
                network_mode="allowlist",
                network_cidrs=("10.0.0.0/8",),
                strategy="preference",
                preferred_backends=("kubernetes", "modal"),
            ),
            allowed_backends=("kubernetes", "modal"),
        )
        assert cidr_decision.selected_backend == "kubernetes"

    def test_resolve_placement_passes_network_policy_domains_and_cidrs(
        self, tmp_path
    ) -> None:
        from bespokelabs.sandbox.sandboxes.service import SandboxService
        from bespokelabs.sandbox.sandboxes.store import SQLiteStore
        from bespokelabs.sandbox.types import NetworkPolicy

        store = SQLiteStore(tmp_path / "net.db", key_pepper="test-pepper")
        cp = SandboxService(
            store=store,
            allowed_backends=("kubernetes", "modal"),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
        )
        try:
            _, key = cp.bootstrap_organization("acme")
            principal = cp.authenticate(key.secret, "sandboxes:create")
            assert principal is not None
            domain_decision = cp.resolve_placement(
                principal,
                config={
                    "network": NetworkPolicy(
                        mode="allowlist", domains=("pypi.org",)
                    )
                },
                placement={
                    "preferred_backends": ("kubernetes", "modal"),
                    "strategy": "preference",
                },
            )
            assert domain_decision.selected_backend == "modal"
            assert (
                domain_decision.rejected["kubernetes"]
                == "unsupported_network_allowlist:domains"
            )

            cidr_decision = cp.resolve_placement(
                principal,
                config={
                    "network": NetworkPolicy(
                        mode="allowlist", cidrs=("10.0.0.0/8",)
                    )
                },
                placement={
                    "preferred_backends": ("kubernetes", "modal"),
                    "strategy": "preference",
                },
            )
            assert cidr_decision.selected_backend == "kubernetes"
        finally:
            cp.close()

    def test_snapshot_restore_rejects_auto_routing(self, tmp_path) -> None:
        from bespokelabs.sandbox.sandboxes.service import SandboxService
        from bespokelabs.sandbox.sandboxes.store import SQLiteStore

        store = SQLiteStore(tmp_path / "snap.db", key_pepper="test-pepper")
        cp = SandboxService(
            store=store,
            allowed_backends=("modal", "tensorlake"),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
        )
        try:
            _, key = cp.bootstrap_organization("acme")
            principal = cp.authenticate(key.secret, "sandboxes:create")
            assert principal is not None
            with pytest.raises(
                ValueError, match="snapshot_id requires an explicit backend"
            ):
                cp.create_sandbox(principal, None, {"snapshot_id": "snap-123"})
            with pytest.raises(
                ValueError, match="snapshot_id requires an explicit backend"
            ):
                cp.create_sandbox(
                    principal, "auto", {"snapshot_id": "snap-123"}
                )
            with pytest.raises(
                ValueError, match="snapshot_id requires an explicit backend"
            ):
                cp.resolve_placement(
                    principal, config={"snapshot_id": "snap-123"}
                )
        finally:
            cp.close()

    def test_control_plane_create_sandbox_auto_routes_and_fails_over_with_idempotency(
        self, tmp_path
    ) -> None:
        from bespokelabs.sandbox.exceptions import SandboxCapacityError
        from bespokelabs.sandbox.sandboxes.errors import ConflictError
        from bespokelabs.sandbox.sandboxes.service import SandboxService
        from bespokelabs.sandbox.sandboxes.store import SQLiteStore
        from bespokelabs.sandbox.types import SandboxResult

        class _FakeRuntime:

            def __init__(self, backend: str) -> None:
                self.provider_resource_id = f"{backend}-1"

            def execute_command(self, *args, **kwargs) -> SandboxResult:
                return SandboxResult(stdout="", stderr="", exit_code=0)

            def estimate_compute_cost(self, seconds: float) -> float:
                return 0.0

            def destroy(self) -> None:
                return None

        attempts: list[str] = []

        def factory(backend: str, **kwargs):
            attempts.append(backend)
            if backend == "daytona":
                raise SandboxCapacityError(
                    "out of capacity", backend="daytona", op="create"
                )
            return _FakeRuntime(backend)

        store = SQLiteStore(tmp_path / "router.db", key_pepper="test-pepper")
        cp = SandboxService(
            store=store,
            sandbox_factory=factory,
            allowed_backends=("daytona", "modal"),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
        )
        try:
            _, key = cp.bootstrap_organization("acme")
            principal = cp.authenticate(key.secret, "sandboxes:create")
            assert principal is not None
            placement = {
                "preferred_backends": ("daytona", "modal"),
                "strategy": "preference",
            }
            record = cp.create_sandbox(
                principal,
                None,
                {"cpu": 2.0, "memory_mb": 2048},
                idempotency_key="idem-auto-1",
                placement=placement,
            )
            assert attempts == ["daytona", "modal"]
            assert record.backend == "modal"
            assert record.status == "running"

            # Only one sandbox record exists (no orphaned failed row).
            sandboxes = store.list_sandboxes(principal.organization_id)
            assert len(sandboxes) == 1
            assert sandboxes[0].id == record.id

            # Replay with the same key (even with backend="auto" and even if
            # all backends become unhealthy) returns the running fallback
            # sandbox without re-routing or calling the factory again.
            store.record_provider_health(
                "daytona",
                status="unconfigured",
                checked_at="2026-01-01T00:00:00+00:00",
                message="down",
                actor_api_key_id=principal.api_key_id,
            )
            store.record_provider_health(
                "modal",
                status="unconfigured",
                checked_at="2026-01-01T00:00:00+00:00",
                message="down",
                actor_api_key_id=principal.api_key_id,
            )
            replayed = cp.create_sandbox(
                principal,
                "auto",
                {"cpu": 2.0, "memory_mb": 2048},
                idempotency_key="idem-auto-1",
                placement=placement,
            )
            assert replayed.id == record.id
            assert replayed.backend == "modal"
            assert replayed.status == "running"
            assert attempts == ["daytona", "modal"]

            # Reusing the key with different config raises ConflictError.
            with pytest.raises(ConflictError):
                cp.create_sandbox(
                    principal,
                    None,
                    {"cpu": 4.0, "memory_mb": 2048},
                    idempotency_key="idem-auto-1",
                    placement=placement,
                )

            # A caller-supplied key resembling the old synthetic failover suffix
            # does not collide.
            store.record_provider_health(
                "modal",
                status="healthy",
                checked_at="2026-01-01T00:01:00+00:00",
                message="ok",
                actor_api_key_id=principal.api_key_id,
            )
            other = cp.create_sandbox(
                principal,
                "modal",
                {"cpu": 2.0, "memory_mb": 2048},
                idempotency_key="idem-auto-1:failover:1",
            )
            assert other.id != record.id
            assert other.backend == "modal"
        finally:
            cp.close()

    def test_api_maps_no_eligible_backend_and_auto_snapshot_to_422(
        self, tmp_path
    ) -> None:
        from fastapi.testclient import TestClient

        from bespokelabs.sandbox.sandboxes.api import create_app
        from bespokelabs.sandbox.sandboxes.service import SandboxService
        from bespokelabs.sandbox.sandboxes.store import SQLiteStore

        store = SQLiteStore(tmp_path / "api.db", key_pepper="test-pepper")
        cp = SandboxService(
            store=store,
            allowed_backends=("docker",),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
        )
        try:
            _, key = cp.bootstrap_organization("acme")
            headers = {"Authorization": f"Bearer {key.secret}"}
            with TestClient(create_app(cp)) as client:
                resp = client.post(
                    "/v1/sandboxes",
                    headers=headers,
                    json={"gpu": "NVIDIA H100 80GB HBM3"},
                )
                assert resp.status_code == 422
                detail = resp.json()["detail"]
                assert detail["code"] == "no_eligible_backend"
                assert detail["retryable"] is False
                assert (
                    detail["rejected"]["docker"]
                    == "unsupported_gpu:NVIDIA H100 80GB HBM3"
                )

                snap_resp = client.post(
                    "/v1/sandboxes",
                    headers=headers,
                    json={"snapshot_id": "snap-123"},
                )
                assert snap_resp.status_code == 422
                assert "snapshot_id requires an explicit backend" in str(
                    snap_resp.json()["detail"]
                )
        finally:
            cp.close()
