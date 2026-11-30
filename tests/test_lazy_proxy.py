import asyncio
import io
import json
import os
import sys
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from gdb_mcp.lazy import (
    LazyBackend,
    _backend_subprocess_env,
    _dispatch_jsonrpc,
    _run_raw_stdio_proxy,
    list_proxy_resources,
    list_proxy_tools,
    read_proxy_resource,
)
from gdb_mcp.prompts import prompt_index, render_prompt
from gdb_mcp.resources import RESOURCE_MIME_TYPE, read_reference_resource

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def _source_tree_env() -> dict[str, str]:
    pythonpath = str(SRC)
    existing = os.environ.get("PYTHONPATH")
    if existing:
        pythonpath = os.pathsep.join([pythonpath, existing])
    return {"PYTHONPATH": pythonpath}


def _tool_payload(result):
    if result.structured_content is not None:
        return result.structured_content
    text = "\n".join(
        item.text for item in result.content if getattr(item, "text", None) is not None
    )
    return json.loads(text)


class _FakeToolResult:
    def __init__(self, payload):
        self.payload = payload

    def model_dump(self, **kwargs):
        return self.payload


class _FakeBackend:
    def __init__(self, result=None, exc=None, *, enable_progress=False):
        self.result = result or {"content": []}
        self.exc = exc
        self.enable_progress = enable_progress
        self.calls = []

    async def call_tool(self, name, arguments, progress_callback=None):
        self.calls.append((name, arguments))
        if progress_callback is not None:
            await progress_callback(50, 100, "tool dispatched")
        if self.exc is not None:
            raise self.exc
        return _FakeToolResult(self.result)


class LazyProxyTests(unittest.TestCase):
    def test_backend_subprocess_env_forwards_backend_configuration(self) -> None:
        names = (
            "GDB_MCP_ALLOW_UNSAFE",
            "GDB_MCP_MAX_SESSIONS",
            "GDB_MCP_OUTPUT_LIMIT_CHARS",
            "GDB_MCP_TOOL_PROFILE",
            "GDB_MCP_TOOLS",
            "GDB_MCP_EXCLUDE_TOOLS",
            "GDB_MCP_PROGRESS",
            "PYTHONPATH",
        )
        previous = {name: os.environ.get(name) for name in names}
        try:
            for name in names:
                os.environ.pop(name, None)
            self.assertIsNone(_backend_subprocess_env())

            os.environ["GDB_MCP_ALLOW_UNSAFE"] = "1"
            os.environ["GDB_MCP_MAX_SESSIONS"] = "2"
            os.environ["GDB_MCP_OUTPUT_LIMIT_CHARS"] = "12345"
            os.environ["GDB_MCP_TOOL_PROFILE"] = "core"
            os.environ["GDB_MCP_TOOLS"] = "gdb_status"
            os.environ["GDB_MCP_EXCLUDE_TOOLS"] = "gdb_execute"
            os.environ["GDB_MCP_PROGRESS"] = "1"
            os.environ["PYTHONPATH"] = "/tmp/src"

            self.assertEqual(
                _backend_subprocess_env(),
                {
                    "GDB_MCP_ALLOW_UNSAFE": "1",
                    "GDB_MCP_MAX_SESSIONS": "2",
                    "GDB_MCP_OUTPUT_LIMIT_CHARS": "12345",
                    "GDB_MCP_TOOL_PROFILE": "core",
                    "GDB_MCP_TOOLS": "gdb_status",
                    "GDB_MCP_EXCLUDE_TOOLS": "gdb_execute",
                    "GDB_MCP_PROGRESS": "1",
                    "PYTHONPATH": "/tmp/src",
                },
            )
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    def test_lazy_backend_from_env_splits_command_and_args(self) -> None:
        names = (
            "GDB_MCP_BACKEND_COMMAND",
            "GDB_MCP_BACKEND_ARGS",
            "GDB_MCP_BACKEND_CWD",
            "GDB_MCP_BACKEND_STARTUP_TIMEOUT",
        )
        previous = {name: os.environ.get(name) for name in names}
        try:
            os.environ["GDB_MCP_BACKEND_COMMAND"] = "python -m gdb_mcp.server"
            os.environ["GDB_MCP_BACKEND_ARGS"] = "--unsafe --max-sessions 2"
            os.environ["GDB_MCP_BACKEND_CWD"] = "/tmp/gdb-mcp"
            os.environ["GDB_MCP_BACKEND_STARTUP_TIMEOUT"] = "7.5"

            backend = LazyBackend.from_env()
            self.assertEqual(backend.command, "python")
            self.assertEqual(
                backend.args,
                ["-m", "gdb_mcp.server", "--unsafe", "--max-sessions", "2"],
            )
            self.assertEqual(backend.cwd, "/tmp/gdb-mcp")
            self.assertEqual(backend.startup_timeout, 7.5)
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    def test_lazy_backend_from_env_rejects_empty_backend_command(self) -> None:
        previous = os.environ.get("GDB_MCP_BACKEND_COMMAND")
        try:
            os.environ["GDB_MCP_BACKEND_COMMAND"] = "   "
            with self.assertRaisesRegex(ValueError, "must not be empty"):
                LazyBackend.from_env()
        finally:
            if previous is None:
                os.environ.pop("GDB_MCP_BACKEND_COMMAND", None)
            else:
                os.environ["GDB_MCP_BACKEND_COMMAND"] = previous

    def test_static_tool_list_matches_full_server_without_backend(self) -> None:
        asyncio.run(self._test_static_tool_list())

    async def _test_static_tool_list(self) -> None:
        tools = await list_proxy_tools()
        names = {tool.name for tool in tools}
        self.assertIn("gdb_create_session", names)
        self.assertIn("gdb_server_health", names)

        backend = LazyBackend(command="/definitely/missing/gdb-mcp-backend")
        self.assertIsNone(backend._session)
        self.assertIsNone(backend._stack)

    def test_static_resources_match_backend_shape_without_backend(self) -> None:
        resources = list_proxy_resources()

        self.assertEqual(len(resources), 5)
        self.assertEqual(resources[0]["uri"], "gdb://workflows/basic")
        self.assertEqual(resources[0]["mimeType"], RESOURCE_MIME_TYPE)
        self.assertEqual(
            read_proxy_resource("gdb://workflows/basic"),
            {
                "contents": [
                    {
                        "uri": "gdb://workflows/basic",
                        "mimeType": RESOURCE_MIME_TYPE,
                        "text": json.dumps(
                            read_reference_resource("gdb://workflows/basic"),
                            indent=2,
                        ),
                    }
                ]
            },
        )

    def test_static_resource_rejects_unknown_uri(self) -> None:
        with self.assertRaisesRegex(ValueError, "Unknown resource"):
            read_proxy_resource("gdb://workflows/missing")

    def test_static_prompts_are_available_without_backend(self) -> None:
        prompts = prompt_index()

        self.assertEqual(
            [prompt["name"] for prompt in prompts],
            ["debug_local", "triage_core", "debug_remote", "analyze_stripped_binary"],
        )
        rendered = render_prompt("debug_remote", {"endpoint": "127.0.0.1:1234"})
        self.assertIn("Safety boundary:", rendered["messages"][0]["content"]["text"])
        with self.assertRaisesRegex(ValueError, "Missing required argument"):
            render_prompt("analyze_stripped_binary")

    def test_dispatch_jsonrpc_forwards_tool_calls(self) -> None:
        asyncio.run(self._test_dispatch_jsonrpc_forwards_tool_calls())

    async def _test_dispatch_jsonrpc_forwards_tool_calls(self) -> None:
        backend = _FakeBackend({"structuredContent": {"ok": True}})
        response = await _dispatch_jsonrpc(
            backend,
            b'{"jsonrpc":"2.0","id":7,"method":"tools/call",'
            b'"params":{"name":"gdb_server_health","arguments":{"verbose":true}}}',
        )

        self.assertEqual(
            response,
            {
                "jsonrpc": "2.0",
                "id": 7,
                "result": {"structuredContent": {"ok": True}},
            },
        )
        self.assertEqual(backend.calls, [("gdb_server_health", {"verbose": True})])

    def test_dispatch_jsonrpc_serves_static_capabilities_without_backend(self) -> None:
        asyncio.run(self._test_dispatch_jsonrpc_serves_static_capabilities_without_backend())

    async def _test_dispatch_jsonrpc_serves_static_capabilities_without_backend(self) -> None:
        backend = _FakeBackend()
        initialized = await _dispatch_jsonrpc(
            backend,
            b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
        )
        resources = await _dispatch_jsonrpc(
            backend,
            b'{"jsonrpc":"2.0","id":2,"method":"resources/list"}',
        )
        read = await _dispatch_jsonrpc(
            backend,
            b'{"jsonrpc":"2.0","id":3,"method":"resources/read",'
            b'"params":{"uri":"gdb://workflows/basic"}}',
        )
        prompts = await _dispatch_jsonrpc(
            backend,
            b'{"jsonrpc":"2.0","id":4,"method":"prompts/list"}',
        )
        prompt = await _dispatch_jsonrpc(
            backend,
            b'{"jsonrpc":"2.0","id":5,"method":"prompts/get",'
            b'"params":{"name":"debug_local","arguments":{"program":"/tmp/a"}}}',
        )

        self.assertEqual(
            initialized["result"]["capabilities"],
            {
                "experimental": {},
                "prompts": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
                "tools": {"listChanged": False},
            },
        )
        self.assertEqual(resources["result"]["resources"], list_proxy_resources())
        self.assertEqual(read["result"], read_proxy_resource("gdb://workflows/basic"))
        self.assertEqual(prompts["result"]["prompts"], prompt_index())
        self.assertEqual(prompt["result"], render_prompt("debug_local", {"program": "/tmp/a"}))
        self.assertEqual(backend.calls, [])

    def test_dispatch_jsonrpc_forwards_requested_progress(self) -> None:
        asyncio.run(self._test_dispatch_jsonrpc_forwards_requested_progress())

    async def _test_dispatch_jsonrpc_forwards_requested_progress(self) -> None:
        notifications = []

        async def emit_progress(token, progress, total, message):
            notifications.append((token, progress, total, message))

        suppressed = await _dispatch_jsonrpc(
            _FakeBackend({"structuredContent": {"ok": True}}, enable_progress=False),
            b'{"jsonrpc":"2.0","id":8,"method":"tools/call",'
            b'"params":{"name":"gdb_continue","arguments":{},'
            b'"_meta":{"progressToken":"outer-progress"}}}',
            emit_progress=emit_progress,
        )
        self.assertEqual(suppressed["result"]["structuredContent"], {"ok": True})
        self.assertEqual(notifications, [])

        response = await _dispatch_jsonrpc(
            _FakeBackend({"structuredContent": {"ok": True}}, enable_progress=True),
            b'{"jsonrpc":"2.0","id":8,"method":"tools/call",'
            b'"params":{"name":"gdb_continue","arguments":{},'
            b'"_meta":{"progressToken":"outer-progress"}}}',
            emit_progress=emit_progress,
        )

        self.assertEqual(response["result"]["structuredContent"], {"ok": True})
        self.assertEqual(notifications, [("outer-progress", 50, 100, "tool dispatched")])

    def test_dispatch_jsonrpc_rejects_bad_tool_arguments(self) -> None:
        asyncio.run(self._test_dispatch_jsonrpc_rejects_bad_tool_arguments())

    async def _test_dispatch_jsonrpc_rejects_bad_tool_arguments(self) -> None:
        response = await _dispatch_jsonrpc(
            _FakeBackend(),
            b'{"jsonrpc":"2.0","id":"bad","method":"tools/call",'
            b'"params":{"name":"gdb_server_health","arguments":[]}}',
        )

        self.assertEqual(response["id"], "bad")
        self.assertEqual(response["error"]["code"], -32000)
        self.assertIn("arguments must be an object", response["error"]["message"])

    def test_dispatch_jsonrpc_handles_notifications_and_unknown_methods(self) -> None:
        asyncio.run(self._test_dispatch_jsonrpc_handles_notifications_and_unknown_methods())

    async def _test_dispatch_jsonrpc_handles_notifications_and_unknown_methods(self) -> None:
        notification = await _dispatch_jsonrpc(
            _FakeBackend(),
            b'{"jsonrpc":"2.0","method":"notifications/initialized"}',
        )
        unknown = await _dispatch_jsonrpc(
            _FakeBackend(),
            b'{"jsonrpc":"2.0","id":3,"method":"unknown/method"}',
        )

        self.assertIsNone(notification)
        self.assertEqual(unknown["id"], 3)
        self.assertEqual(unknown["error"]["code"], -32601)

    def test_dispatch_jsonrpc_reports_backend_start_failure(self) -> None:
        asyncio.run(self._test_dispatch_jsonrpc_reports_backend_start_failure())

    async def _test_dispatch_jsonrpc_reports_backend_start_failure(self) -> None:
        response = await _dispatch_jsonrpc(
            _FakeBackend(exc=RuntimeError("backend failed")),
            b'{"jsonrpc":"2.0","id":5,"method":"tools/call",'
            b'"params":{"name":"gdb_server_health"}}',
        )

        self.assertEqual(response["id"], 5)
        self.assertEqual(response["error"]["code"], -32000)
        self.assertIn("backend failed", response["error"]["message"])

    def test_dispatch_jsonrpc_ignores_invalid_notification_json(self) -> None:
        asyncio.run(self._test_dispatch_jsonrpc_ignores_invalid_notification_json())

    async def _test_dispatch_jsonrpc_ignores_invalid_notification_json(self) -> None:
        response = await _dispatch_jsonrpc(_FakeBackend(), b"not json")

        self.assertIsNone(response)

    def test_stdio_list_tools_does_not_start_backend(self) -> None:
        asyncio.run(self._test_stdio_list_tools_does_not_start_backend())

    async def _test_stdio_list_tools_does_not_start_backend(self) -> None:
        params = StdioServerParameters(
            command=sys.executable,
            args=[
                "-m",
                "gdb_mcp.lazy",
                "--backend-command",
                "/definitely/missing/gdb-mcp-backend",
            ],
            env=_source_tree_env(),
            cwd=ROOT,
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()

        names = {tool.name for tool in tools.tools}
        self.assertIn("gdb_create_session", names)
        self.assertIn("gdb_server_health", names)

    def test_stdio_resources_do_not_start_backend(self) -> None:
        asyncio.run(self._test_stdio_resources_do_not_start_backend())

    async def _test_stdio_resources_do_not_start_backend(self) -> None:
        params = StdioServerParameters(
            command=sys.executable,
            args=[
                "-m",
                "gdb_mcp.lazy",
                "--backend-command",
                "/definitely/missing/gdb-mcp-backend",
            ],
            env=_source_tree_env(),
            cwd=ROOT,
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                initialized = await session.initialize()
                resources = await session.list_resources()
                contents = await session.read_resource("gdb://workflows/basic")
                prompts = await session.list_prompts()
                prompt = await session.get_prompt("debug_local", {"program": "/tmp/a"})

        self.assertIsNotNone(initialized.capabilities.resources)
        self.assertIsNotNone(initialized.capabilities.prompts)
        self.assertEqual(
            [str(resource.uri) for resource in resources.resources],
            [resource["uri"] for resource in list_proxy_resources()],
        )
        self.assertEqual(contents.contents[0].mime_type, RESOURCE_MIME_TYPE)
        self.assertEqual(
            json.loads(contents.contents[0].text),
            read_reference_resource("gdb://workflows/basic"),
        )
        self.assertEqual(
            [item.name for item in prompts.prompts],
            [item["name"] for item in prompt_index()],
        )
        self.assertIn("Safety boundary:", prompt.messages[0].content.text)

    def test_stdio_call_tool_starts_backend_and_forwards(self) -> None:
        asyncio.run(self._test_stdio_call_tool_starts_backend_and_forwards())

    async def _test_stdio_call_tool_starts_backend_and_forwards(self) -> None:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "gdb_mcp.lazy"],
            env=_source_tree_env(),
            cwd=ROOT,
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool("gdb_server_health", {})

        payload = _tool_payload(result)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["name"], "gdb-mcp")

    def test_stdio_backend_inherits_environment_configuration(self) -> None:
        asyncio.run(self._test_stdio_backend_inherits_environment_configuration())

    async def _test_stdio_backend_inherits_environment_configuration(self) -> None:
        env = {
            **_source_tree_env(),
            "GDB_MCP_ALLOW_UNSAFE": "1",
            "GDB_MCP_MAX_SESSIONS": "2",
            "GDB_MCP_OUTPUT_LIMIT_CHARS": "12345",
        }
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "gdb_mcp.lazy"],
            env=env,
            cwd=ROOT,
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool("gdb_server_health", {})

        payload = _tool_payload(result)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["unsafe_execute_enabled"])
        self.assertEqual(payload["max_sessions"], 2)
        self.assertEqual(payload["output_limit_chars"], 12345)

    def test_user_facing_gdb_mcp_command_is_lazy_proxy(self) -> None:
        asyncio.run(self._test_user_facing_gdb_mcp_command_is_lazy_proxy())

    async def _test_user_facing_gdb_mcp_command_is_lazy_proxy(self) -> None:
        params = StdioServerParameters(command="uv", args=["run", "gdb-mcp"])
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()

        names = {tool.name for tool in tools.tools}
        self.assertIn("gdb_create_session", names)
        self.assertIn("gdb_server_health", names)

    def test_stdio_proxy_preserves_backend_multi_session_state(self) -> None:
        asyncio.run(self._test_stdio_proxy_preserves_backend_multi_session_state())

    async def _test_stdio_proxy_preserves_backend_multi_session_state(self) -> None:
        fake_gdb = Path(__file__).parent / "fixtures" / "fake_gdb.py"
        fake_gdb.chmod(0o755)
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "gdb_mcp.lazy"],
            env=_source_tree_env(),
            cwd=ROOT,
        )
        session_ids: list[str] = []
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                for _ in range(2):
                    result = await session.call_tool(
                        "gdb_create_session",
                        {"gdb_path": str(fake_gdb)},
                    )
                    payload = _tool_payload(result)
                    self.assertTrue(payload["ok"])
                    session_ids.append(payload["session"]["session_id"])

                result = await session.call_tool("gdb_list_sessions", {})
                payload = _tool_payload(result)
                self.assertTrue(payload["ok"])
                self.assertGreaterEqual(len(payload["sessions"]), 2)
                listed = {item["session_id"] for item in payload["sessions"]}
                self.assertTrue(set(session_ids).issubset(listed))

                for session_id in session_ids:
                    await session.call_tool(
                        "gdb_close_session",
                        {"session_id": session_id},
                    )

    def test_lazy_backend_http_client_sends_bearer_token_and_extended_timeout(self) -> None:
        asyncio.run(self._test_lazy_backend_http_client())

    async def _test_lazy_backend_http_client(self) -> None:
        captured: dict[str, object] = {}

        class FakeAsyncClient:
            def __init__(self, *, headers=None, timeout=None):
                captured["headers"] = headers
                captured["timeout"] = timeout

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        @asynccontextmanager
        async def fake_streamable_http_client(url, *, http_client=None):
            captured["url"] = url
            yield object(), object()

        class FakeClientSession:
            def __init__(self, read, write):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def initialize(self):
                return None

            async def call_tool(self, name, arguments, progress_callback=None):
                return _FakeToolResult({"ok": True})

        backend = LazyBackend(
            url="https://debug.example/mcp",
            http_auth_token="my-secret",
            startup_timeout=7.5,
        )
        with (
            patch("httpx2.AsyncClient", FakeAsyncClient),
            patch("gdb_mcp.lazy.streamable_http_client", fake_streamable_http_client),
            patch("gdb_mcp.lazy.ClientSession", FakeClientSession),
        ):
            result = await backend.call_tool("gdb_server_health", {})
            await backend.close()

        self.assertEqual(result.payload, {"ok": True})
        self.assertEqual(captured["url"], "https://debug.example/mcp")
        self.assertEqual(captured["headers"], {"Authorization": "Bearer my-secret"})
        self.assertEqual(captured["timeout"].connect, 7.5)
        self.assertGreaterEqual(captured["timeout"].read, 300.0)

    def test_raw_stdio_proxy_handles_request_larger_than_64kib(self) -> None:
        asyncio.run(self._test_raw_stdio_proxy_large_request())

    async def _test_raw_stdio_proxy_large_request(self) -> None:
        r_fd, w_fd = os.pipe()
        large_payload = {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "gdb_server_health",
                "arguments": {"blob": "A" * 70_000},
            },
        }
        raw_line = (json.dumps(large_payload) + "\n").encode("utf-8")
        out_buf = io.BytesIO()

        class FakeStdStream:
            def __init__(self, buf):
                self.buffer = buf

        def _feed_pipe() -> None:
            try:
                view = memoryview(raw_line)
                written = 0
                while written < len(view):
                    written += os.write(w_fd, view[written:])
            finally:
                os.close(w_fd)

        with os.fdopen(r_fd, "rb", buffering=0) as r_stream:
            writer_task = asyncio.create_task(asyncio.to_thread(_feed_pipe))
            backend = _FakeBackend({"content": [], "structuredContent": {"ok": True}})
            with (
                patch.object(sys, "stdin", FakeStdStream(r_stream)),
                patch.object(sys, "stdout", FakeStdStream(out_buf)),
            ):
                await _run_raw_stdio_proxy(backend)
            await writer_task

        self.assertEqual(len(backend.calls), 1)
        self.assertEqual(backend.calls[0][0], "gdb_server_health")
        self.assertEqual(len(backend.calls[0][1]["blob"]), 70_000)
        response = json.loads(out_buf.getvalue().decode("utf-8").strip())
        self.assertEqual(response["id"], 99)
        self.assertEqual(response["result"]["structuredContent"], {"ok": True})


if __name__ == "__main__":
    unittest.main()
