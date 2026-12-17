"""Tests for the one-key HTTP sandbox client."""

from __future__ import annotations

import io
import json
import traceback
import unittest
import urllib.error
import urllib.request
from unittest import mock

from bespokelabs.sandbox.remote import RemoteSandboxClient, RemoteSandboxError
from bespokelabs.sandbox.types import NetworkPolicy


class FakeResponse:

    def __init__(self, payload: object) -> None:
        self._body = json.dumps(payload).encode()

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    def read(self) -> bytes:
        return self._body


class RemoteSandboxClientTest(unittest.TestCase):

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    def test_one_key_creates_and_executes_across_gateway(
        self, urlopen: mock.MagicMock
    ) -> None:
        urlopen.side_effect = [
            FakeResponse({"id": "sbx_1", "backend": "e2b"}),
            FakeResponse(
                {
                    "request_id": "stable-request",
                    "stdout": "42\n",
                    "stderr": "",
                    "exit_code": 0,
                    "usage": {"customer_cost_usd": "0.001"},
                }
            ),
            FakeResponse({"id": "sbx_1", "status": "destroyed"}),
        ]
        client = RemoteSandboxClient("https://sandbox.example", "bsk_live_test")

        with client.create(
            "e2b", cpu=2, idempotency_key="create-stable"
        ) as sandbox:
            result = sandbox.execute_code(
                "print(6 * 7)", idempotency_key="stable-request"
            )

        self.assertEqual(result.stdout, "42\n")
        self.assertEqual(result.usage["customer_cost_usd"], "0.001")
        create_request = urlopen.call_args_list[0].args[0]
        execute_request = urlopen.call_args_list[1].args[0]
        self.assertEqual(
            create_request.get_header("Authorization"),
            "Bearer bsk_live_test",
        )
        self.assertEqual(
            create_request.get_header("Idempotency-key"), "create-stable"
        )
        self.assertEqual(
            execute_request.get_header("Idempotency-key"), "stable-request"
        )
        self.assertEqual(json.loads(create_request.data)["backend"], "e2b")

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    def test_cost_query_encodes_filters(self, urlopen: mock.MagicMock) -> None:
        urlopen.return_value = FakeResponse({"items": []})
        client = RemoteSandboxClient("https://sandbox.example", "key")
        client.costs(
            group_by="day",
            start="2026-01-01T00:00:00+00:00",
            end="2026-02-01T00:00:00+00:00",
        )
        request = urlopen.call_args.args[0]
        self.assertIn("group_by=day", request.full_url)
        self.assertIn("%2B00%3A00", request.full_url)

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    def test_reconciliation_endpoints(self, urlopen: mock.MagicMock) -> None:
        urlopen.side_effect = [
            FakeResponse({"total": 0}),
            FakeResponse({"status": "ok"}),
        ]
        client = RemoteSandboxClient("https://sandbox.example", "key")

        self.assertEqual(client.reconciliation(), {"total": 0})
        self.assertEqual(client.reconcile("daytona"), {"status": "ok"})

        self.assertTrue(
            urlopen.call_args_list[0]
            .args[0]
            .full_url.endswith("/v1/reconciliation")
        )
        self.assertTrue(
            urlopen.call_args_list[1]
            .args[0]
            .full_url.endswith("/v1/reconciliation/daytona")
        )

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    def test_empty_idempotency_keys_are_rejected_locally(
        self, urlopen: mock.MagicMock
    ) -> None:
        client = RemoteSandboxClient("https://sandbox.example", "key")

        with self.assertRaisesRegex(ValueError, "1 to 255"):
            client.create("daytona", idempotency_key="")

        urlopen.return_value = FakeResponse(
            {"id": "sbx_1", "backend": "daytona"}
        )
        sandbox = client.create("daytona", idempotency_key="create")
        with self.assertRaisesRegex(ValueError, "1 to 255"):
            sandbox.execute_code("print(1)", idempotency_key="")

        self.assertEqual(urlopen.call_count, 1)

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    def test_structured_provider_error_fields_are_exposed(
        self, urlopen: mock.MagicMock
    ) -> None:
        payload = {
            "detail": {
                "message": "Provider request timed out.",
                "code": "timeout",
                "backend": "daytona",
                "op": "create",
                "retryable": False,
                "outcome": "unknown",
                "context": {"cleanup_status": "unknown"},
            }
        }
        urlopen.side_effect = urllib.error.HTTPError(
            "https://sandbox.example/v1/sandboxes",
            504,
            "Gateway Timeout",
            {},
            io.BytesIO(json.dumps(payload).encode()),
        )
        client = RemoteSandboxClient("https://sandbox.example", "product-key")

        with self.assertRaises(RemoteSandboxError) as ctx:
            client.create("daytona", idempotency_key="ambiguous")

        error = ctx.exception
        self.assertEqual(str(error), "Provider request timed out.")
        self.assertEqual(error.status_code, 504)
        self.assertEqual(error.code, "timeout")
        self.assertEqual(error.backend, "daytona")
        self.assertEqual(error.op, "create")
        self.assertFalse(error.retryable)
        self.assertEqual(error.outcome, "unknown")
        self.assertEqual(error.context, {"cleanup_status": "unknown"})

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    def test_api_prefix_normalization_and_empty_prefix(
        self, urlopen: mock.MagicMock
    ) -> None:
        cases = [
            ("/v1", "https://gw.example/x/v1/sandboxes"),
            ("/v1/", "https://gw.example/x/v1/sandboxes"),
            ("", "https://gw.example/x/sandboxes"),
            ("/", "https://gw.example/x/sandboxes"),
            ("v2", "https://gw.example/x/v2/sandboxes"),
            ("/custom/v2", "https://gw.example/x/custom/v2/sandboxes"),
            ("custom/v2/", "https://gw.example/x/custom/v2/sandboxes"),
            ("v1.0", "https://gw.example/x/v1.0/sandboxes"),
        ]
        for prefix, expected_url in cases:
            with self.subTest(api_prefix=prefix):
                urlopen.reset_mock()
                urlopen.return_value = FakeResponse(
                    {"id": "sbx_1", "backend": "e2b"}
                )
                client = RemoteSandboxClient(
                    "https://gw.example/x",
                    "key",
                    api_prefix=prefix,
                    extra_headers={"X-Gateway-Token": "tok-1"},
                )
                client.create("e2b")
                req = urlopen.call_args.args[0]
                self.assertEqual(req.get_method(), "POST")
                self.assertEqual(req.full_url, expected_url)
                self.assertEqual(req.get_header("X-gateway-token"), "tok-1")

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    def test_api_prefix_applies_to_all_sandbox_routes(
        self, urlopen: mock.MagicMock
    ) -> None:
        urlopen.side_effect = [
            FakeResponse({"id": "sbx_1", "backend": "e2b"}),  # create
            FakeResponse({"id": "sbx_1", "backend": "e2b"}),  # get
            FakeResponse({"id": "sbx_1", "backend": "e2b"}),  # attach
            FakeResponse([]),  # list
            FakeResponse({"items": []}),  # terminate_by_labels
            FakeResponse({"items": []}),  # list_snapshots
            FakeResponse({"items": []}),  # costs
            FakeResponse({"total": 0}),  # reconciliation
            FakeResponse({"status": "ok"}),  # reconcile
            FakeResponse(
                {
                    "stdout": "",
                    "stderr": "",
                    "exit_code": 0,
                    "request_id": "r1",
                    "usage": {},
                }
            ),  # execute_code
            FakeResponse(
                {
                    "text": "hi",
                    "stdout": "",
                    "stderr": "",
                    "exit_code": 0,
                    "request_id": "r2",
                    "usage": {},
                }
            ),  # run_agent
            FakeResponse(None),  # set_network
            FakeResponse({"items": []}),  # list_files
            FakeResponse({"id": "sbx_1", "status": "destroyed"}),  # destroy
        ]
        client = RemoteSandboxClient(
            "https://gw.example/x", "key", api_prefix="/custom/v2"
        )
        sbx = client.create("e2b")
        client.get("sbx_1")
        client.attach("sbx_1")
        client.list()
        client.terminate_by_labels({"env": "test"})
        client.list_snapshots()
        client.costs()
        client.reconciliation()
        client.reconcile("e2b")
        sbx.execute_code("1+1")
        sbx.run_agent("hi")
        sbx.set_network(NetworkPolicy(mode="none"))
        sbx.list_files("/")
        sbx.destroy()

        urls = [call.args[0].full_url for call in urlopen.call_args_list]
        base = "https://gw.example/x/custom/v2"
        expected = [
            f"{base}/sandboxes",
            f"{base}/sandboxes/sbx_1",
            f"{base}/sandboxes/sbx_1/attach",
            f"{base}/sandboxes",
            f"{base}/sandboxes/terminate",
            f"{base}/snapshots",
            f"{base}/costs?group_by=sandbox",
            f"{base}/reconciliation",
            f"{base}/reconciliation/e2b",
            f"{base}/sandboxes/sbx_1/execute",
            f"{base}/sandboxes/sbx_1/agent",
            f"{base}/sandboxes/sbx_1/network",
            f"{base}/sandboxes/sbx_1/files?path=%2F",
            f"{base}/sandboxes/sbx_1",
        ]
        self.assertEqual(urls, expected)

    def test_invalid_api_prefix_rejected(self) -> None:
        invalid = [
            "..",
            ".",
            "/../v1",
            "/v1/..",
            "/./v1",
            " /v1",
            "/v1 ",
            "/v1\n",
            "/v1\r",
            "/v1\x00",
            "/v1?foo=1",
            "/v1#frag",
            "/v1%2f..",
            "/v1\\foo",
            "//evil",
            "/v1//v2",
            "///",
            "/v1/é",
            "/a" * 600,
            "/" + "/".join(["a"] * 33),
            None,
            123,
        ]
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "Invalid api_prefix"):
                    RemoteSandboxClient(
                        "https://gw.example",
                        "key",
                        api_prefix=value,  # type: ignore[arg-type]
                    )

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    def test_extra_headers_static_and_callable(
        self, urlopen: mock.MagicMock
    ) -> None:
        supplied = {"X-Tenant": "t1"}
        client = RemoteSandboxClient(
            "https://gw.example", "key", extra_headers=supplied
        )
        supplied["X-Later"] = "ignored"
        urlopen.return_value = FakeResponse([])
        client.list()
        req = urlopen.call_args.args[0]
        self.assertEqual(req.get_header("X-tenant"), "t1")
        self.assertIsNone(req.get_header("X-later"))
        self.assertEqual(req.get_header("Authorization"), "Bearer key")

        counter = 0

        def fresh() -> dict[str, str]:
            nonlocal counter
            counter += 1
            return {"X-Token": f"tok-{counter}"}

        dyn = RemoteSandboxClient(
            "https://gw.example", "key", extra_headers=fresh
        )
        self.assertEqual(counter, 0)
        dyn.list()
        dyn.list()
        tokens = [
            call.args[0].get_header("X-token")
            for call in urlopen.call_args_list[-2:]
        ]
        self.assertEqual(tokens, ["tok-1", "tok-2"])

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    def test_extra_headers_rejects_protected_and_invalid(
        self, urlopen: mock.MagicMock
    ) -> None:
        protected = [
            "Authorization",
            "authorization",
            "Host",
            "Content-Length",
            "Transfer-Encoding",
            "Idempotency-Key",
            "Content-Type",
            "Accept",
            "Connection",
            "User-Agent",
        ]
        for name in protected:
            with self.subTest(name=name):
                with self.assertRaises(RemoteSandboxError) as ctx:
                    RemoteSandboxClient(
                        "https://gw.example",
                        "key",
                        extra_headers={name: "secret-override"},
                    )
                self.assertEqual(ctx.exception.code, "extra_headers")
                self.assertNotIn(
                    "secret-override",
                    "".join(traceback.format_exception(ctx.exception)),
                )

        with self.assertRaises(RemoteSandboxError) as ctx:
            RemoteSandboxClient(
                "https://gw.example",
                "key",
                extra_headers={"X-Bad": "secret\r\nX-Injected: 1"},
            )
        self.assertEqual(ctx.exception.code, "extra_headers")
        self.assertNotIn("secret", str(ctx.exception))

        def failing() -> dict[str, str]:
            raise RuntimeError("secret-token")

        client = RemoteSandboxClient(
            "https://gw.example", "key", extra_headers=failing
        )
        with self.assertRaises(RemoteSandboxError) as ctx:
            client.list()
        self.assertEqual(ctx.exception.code, "extra_headers")
        self.assertIn("RuntimeError", str(ctx.exception))
        self.assertNotIn("secret-token", str(ctx.exception))
        urlopen.assert_not_called()

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    @mock.patch("bespokelabs.sandbox.remote.urllib.request.build_opener")
    def test_trust_env_false_uses_empty_proxy_handler(
        self, build_opener: mock.MagicMock, urlopen: mock.MagicMock
    ) -> None:
        fake_opener = mock.MagicMock()
        fake_opener.open.return_value = FakeResponse([])
        build_opener.return_value = fake_opener

        client = RemoteSandboxClient(
            "https://gw.example", "key", trust_env=False, timeout_secs=12.5
        )
        client.list()

        build_opener.assert_called_once()
        handler = build_opener.call_args.args[0]
        self.assertIsInstance(handler, urllib.request.ProxyHandler)
        self.assertEqual(handler.proxies, {})
        fake_opener.open.assert_called_once()
        self.assertEqual(fake_opener.open.call_args.kwargs, {"timeout": 12.5})
        urlopen.assert_not_called()

        with self.assertRaisesRegex(ValueError, "trust_env must be a boolean"):
            RemoteSandboxClient(
                "https://gw.example",
                "key",
                trust_env="false",  # type: ignore[arg-type]
            )


if __name__ == "__main__":
    unittest.main()
