from __future__ import annotations

import unittest
from decimal import Decimal
from unittest import mock

from bespokelabs.sandbox import Sandbox, pricing
from bespokelabs.sandbox.jobs.models import JobBinding
from bespokelabs.sandbox.jobs.service import default_job_hourly_rate
from bespokelabs.sandbox.sandboxes.service import SandboxService
from bespokelabs.sandbox.types import JobSpec, SandboxConfig


class PricingRateCardTests(unittest.TestCase):

    def test_modal_sandbox_tier_vs_standard_tier(self) -> None:
        sandbox_hourly = pricing.cost_per_hour_usd(
            "modal", vcpu=1.0, ram_gib=1.0, tier="sandbox"
        )
        standard_hourly = pricing.cost_per_hour_usd(
            "modal", vcpu=1.0, ram_gib=1.0, tier="standard"
        )
        none_tier_hourly = pricing.cost_per_hour_usd(
            "modal", vcpu=1.0, ram_gib=1.0, tier=None
        )
        self.assertEqual(sandbox_hourly, Decimal("0.165924"))
        self.assertEqual(standard_hourly, Decimal("0.0568"))
        self.assertEqual(none_tier_hourly, Decimal("0.0568"))
        self.assertGreater(sandbox_hourly, standard_hourly * Decimal("2.5"))
        # Default tier is "sandbox".
        self.assertAlmostEqual(
            pricing.cost_per_second("modal"),
            float(sandbox_hourly / Decimal("3600")),
            places=12,
        )

    def test_modal_gpu_rates_and_normalization(self) -> None:
        cpu_only = pricing.cost_per_hour_usd("modal", vcpu=4.0, ram_gib=16.0)
        h100_one = pricing.cost_per_hour_usd(
            "modal", vcpu=4.0, ram_gib=16.0, gpu="H100"
        )
        self.assertEqual(h100_one - cpu_only, Decimal("3.9492"))

        for spec in ("H100!", "H100+", "h100", " H100! "):
            with self.subTest(spec=spec):
                self.assertEqual(
                    pricing.cost_per_hour_usd(
                        "modal", vcpu=4.0, ram_gib=16.0, gpu=spec
                    ),
                    h100_one,
                )

        h100_two_spec = pricing.cost_per_hour_usd(
            "modal", vcpu=4.0, ram_gib=16.0, gpu="H100!:2"
        )
        h100_two_count = pricing.cost_per_hour_usd(
            "modal", vcpu=4.0, ram_gib=16.0, gpu="H100", gpu_count=2
        )
        self.assertEqual(h100_two_spec, h100_two_count)
        self.assertEqual(h100_two_spec - cpu_only, Decimal("7.8984"))

        # Unknown GPU books CPU/RAM only in cost_per_hour_usd / cost_per_second.
        unknown_gpu = pricing.cost_per_hour_usd(
            "modal", vcpu=4.0, ram_gib=16.0, gpu="UNKNOWN-GPU"
        )
        self.assertEqual(unknown_gpu, cpu_only)

    def test_daytona_disk_rate_and_free_allowance(self) -> None:
        base = pricing.cost_per_hour_usd("daytona", vcpu=1.0, ram_gib=1.0)
        self.assertEqual(base, Decimal("0.054"))
        self.assertEqual(
            pricing.cost_per_hour_usd(
                "daytona", vcpu=1.0, ram_gib=1.0, disk_gib=3.0
            ),
            base,
        )
        self.assertEqual(
            pricing.cost_per_hour_usd(
                "daytona", vcpu=1.0, ram_gib=1.0, disk_gib=5.0
            ),
            base,
        )
        with_disk = pricing.cost_per_hour_usd(
            "daytona", vcpu=1.0, ram_gib=1.0, disk_gib=50.0
        )
        self.assertEqual(with_disk - base, Decimal("0.000108") * Decimal("45"))

    def test_unknown_and_local_backends_return_zero(self) -> None:
        self.assertEqual(pricing.cost_per_second("does-not-exist"), 0.0)
        self.assertEqual(
            pricing.cost_per_hour_usd("local", vcpu=8.0), Decimal("0")
        )

    def test_sandbox_estimate_compute_cost_uses_request_not_limit(self) -> None:
        sb = object.__new__(Sandbox)
        sb._session = mock.MagicMock(spec=[])
        sb._config = SandboxConfig(
            backend="modal",
            cpu=2,
            cpu_limit=8,
            memory_mb=4096,
            memory_limit_mb=32768,
            gpu="H100!",
        )
        expected = float(
            pricing.cost_per_hour_usd(
                "modal", vcpu=2.0, ram_gib=4.0, gpu="H100", tier="sandbox"
            )
            / Decimal("3600")
            * Decimal("60")
        )
        self.assertAlmostEqual(
            sb.estimate_compute_cost(60.0), expected, places=12
        )

        sb_daytona = object.__new__(Sandbox)
        sb_daytona._session = mock.MagicMock(spec=[])
        sb_daytona._config = SandboxConfig(
            backend="daytona",
            cpu=2,
            memory_mb=2048,
            disk_mb=50 * 1024,
        )
        expected_daytona = float(
            pricing.cost_per_hour_usd(
                "daytona",
                vcpu=2.0,
                ram_gib=2.0,
                disk_gib=50.0,
                tier="sandbox",
            )
        )
        self.assertAlmostEqual(
            sb_daytona.estimate_compute_cost(3600.0),
            expected_daytona,
            places=12,
        )

    def test_sandbox_service_and_job_rate_helpers(self) -> None:
        daytona_rate = SandboxService._estimate_hourly_rate(
            "daytona", {"cpu": 1, "memory_mb": 1024}
        )
        self.assertEqual(daytona_rate, Decimal("0.054"))

        modal_gpu_rate = SandboxService._estimate_hourly_rate(
            "modal", {"cpu": 2, "memory_mb": 2048, "gpu": "H100!"}
        )
        self.assertEqual(
            modal_gpu_rate,
            pricing.cost_per_hour_usd(
                "modal", vcpu=2.0, ram_gib=2.0, gpu="H100", tier="sandbox"
            ),
        )

        modal_binding = JobBinding(
            id="b-1",
            version=1,
            backend="modal",
            account="acct-1",
            project="proj-1",
            region="us-east-1",
        )
        job_rate = default_job_hourly_rate(
            modal_binding,
            JobSpec(command=["echo"], cpu=2, memory_mb=2048, gpu="H100!:2"),
        )
        self.assertEqual(job_rate, Decimal("8.012"))

        placement_rate = SandboxService._estimate_hourly_rate(
            "modal",
            {"cpu": 2, "memory_mb": 2048},
            gpu_type="H100",
            gpu_count=2,
        )
        self.assertEqual(placement_rate, Decimal("8.230248"))

        # config.gpu paired with placement gpu_count (no suffix -> multiply; with suffix -> no double-count)
        self.assertEqual(
            SandboxService._estimate_hourly_rate(
                "modal",
                {"cpu": 2, "memory_mb": 2048, "gpu": "H100"},
                gpu_count=2,
            ),
            Decimal("8.230248"),
        )
        self.assertEqual(
            SandboxService._estimate_hourly_rate(
                "modal",
                {"cpu": 2, "memory_mb": 2048, "gpu": "H100:2"},
                gpu_count=2,
            ),
            Decimal("8.230248"),
        )
        self.assertEqual(
            SandboxService._estimate_hourly_rate(
                "modal",
                {"cpu": 2, "memory_mb": 2048, "gpu": "H100:1"},
                gpu_count=2,
            ),
            Decimal("8.230248"),
        )

        # Explicit None GPU override disables GPU pricing.
        sb_no_gpu = object.__new__(Sandbox)
        sb_no_gpu._session = mock.MagicMock(spec=[])
        sb_no_gpu._config = SandboxConfig(
            backend="modal",
            cpu=1,
            memory_mb=1024,
            gpu="H100",
            backend_options={"gpu": None},
        )
        self.assertAlmostEqual(
            sb_no_gpu.estimate_compute_cost(3600.0), 0.165924, places=12
        )

        sb_override = object.__new__(Sandbox)
        sb_override._session = mock.MagicMock(spec=[])
        sb_override._config = SandboxConfig(
            backend="modal",
            cpu=1,
            memory_mb=1024,
            gpu="T4",
            backend_options={"gpu": "B200"},
        )
        expected_b200 = float(
            pricing.cost_per_hour_usd(
                "modal", vcpu=1.0, ram_gib=1.0, gpu="B200", tier="sandbox"
            )
        )
        self.assertAlmostEqual(
            sb_override.estimate_compute_cost(3600.0), expected_b200, places=12
        )

        unknown_job_rate = default_job_hourly_rate(
            modal_binding, JobSpec(command=["echo"], gpu="NO-SUCH-GPU")
        )
        self.assertIsNone(unknown_job_rate)


if __name__ == "__main__":
    unittest.main()
