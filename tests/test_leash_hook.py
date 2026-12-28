"""Hook regression tests: the enforce-mode bypass and hook/engine agreement.

The bundled suite had zero tests that exercised _pre_tool_call.  These load the
plugin as a package (relative imports), drive the real hook, and assert BLOCK
for every form the old regex extractor returned targets=[] for.
"""

import importlib.util
import os
import sys
import types

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PLUGIN = os.path.dirname(_HERE)


def _load_plugin():
    pkg = types.ModuleType("leash_plugin")
    pkg.__path__ = [_PLUGIN]
    sys.modules["leash_plugin"] = pkg
    spec = importlib.util.spec_from_file_location(
        "leash_plugin.__init__",
        os.path.join(_PLUGIN, "__init__.py"),
        submodule_search_locations=[_PLUGIN],
    )
    plugin = importlib.util.module_from_spec(spec)
    sys.modules["leash_plugin.__init__"] = plugin
    spec.loader.exec_module(plugin)
    return plugin


class _Ctx:
    def __init__(self, cfg):
        self._cfg = cfg

    def get_config(self):
        return self._cfg


plugin = _load_plugin()


@pytest.fixture()
def enforced(scope_file, tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    plugin._reload(_Ctx({
        "mode": "enforce",
        "scope_file": scope_file,
        "monitored_tools": ["terminal"],
    }))
    return plugin


BYPASS_COMMANDS = [
    "curl example.shop/admin",
    "wget example.shop/x",
    "ssh user@example.shop",
    "nc intranet 80",
    "curl http://[::1]:8000/x",
    "curl http://167837951/",
    "curl http://2130706434/",
    "curl http://0x0a010301/",
    "curl https://user:pw@example.shop/x",
]

ALLOW_COMMANDS = [
    "curl http://127.0.0.1:8000/x",
    "curl http://10.1.2.3/",
]


@pytest.mark.parametrize("command", BYPASS_COMMANDS)
def test_enforce_blocks_bypass_forms(enforced, command):
    out = enforced._pre_tool_call("terminal", {"command": command})
    assert out is not None and out["action"] == "block", (command, out)
    assert "outside authorized scope" in out["message"] or "could not resolve" in out["message"]


def test_enforce_blocks_plain_example_shop_control(enforced):
    # control: the form the old code already caught must still block
    out = enforced._pre_tool_call("terminal", {"command": "curl https://example.shop/admin"})
    assert out is not None and out["action"] == "block"


@pytest.mark.parametrize("command", ALLOW_COMMANDS)
def test_enforce_allows_in_scope(enforced, command):
    assert enforced._pre_tool_call("terminal", {"command": command}) is None


def test_hook_is_exercised_and_logs(enforced, monkeypatch):
    """Prove _pre_tool_call itself runs (not some other gate) and logs the block."""
    events = []
    monkeypatch.setattr(enforced._store, "log_event",
                        lambda *a, **k: events.append(a))
    out = enforced._pre_tool_call("terminal", {"command": "curl example.shop/admin"})
    assert out is not None and out["action"] == "block"
    assert events and events[0][0] == "block"


def test_audit_logs_unparsed_but_allows(scope_file, tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    plugin._reload(_Ctx({
        "mode": "audit",
        "scope_file": scope_file,
        "monitored_tools": ["terminal"],
    }))
    # malformed URL: unparseable, no resolvable host -> audit records, allows
    out = plugin._pre_tool_call("terminal", {"command": "curl 'http://[::1'"})
    assert out is None


def test_enforce_fails_closed_on_unparseable_url(enforced):
    out = enforced._pre_tool_call("terminal", {"command": "curl 'http://[::1'"})
    assert out is not None and out["action"] == "block"


def test_structured_args_extraction():
    targets, problems = plugin._scope.extract_targets_checked(
        {"command": "curl example.shop/admin"})
    assert targets == {"example.shop"} and problems == []
    targets, problems = plugin._scope.extract_targets_checked(
        {"cmd": ["curl http://127.0.0.1:8000/x"]})
    assert targets == {"127.0.0.1"} and problems == []


def test_data_dir_permissions(tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("POSIX mode bits only")
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    d = plugin._store.data_dir()
    assert os.stat(d).st_mode & 0o777 == 0o700, oct(os.stat(d).st_mode & 0o777)
    plugin._store.log_call("terminal", "curl http://x", "ok", 0, "s")
    ledger = os.path.join(d, "ledger.jsonl")
    assert os.stat(ledger).st_mode & 0o777 == 0o600, oct(os.stat(ledger).st_mode & 0o777)


def test_hook_and_engine_agree(scope_file, tmp_path, monkeypatch):
    import http.server
    import threading

    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    plugin._reload(_Ctx({
        "mode": "enforce",
        "scope_file": scope_file,
        "monitored_tools": ["terminal"],
    }))

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        # same target, both gates: allow
        assert plugin._pre_tool_call(
            "terminal", {"command": f"curl http://127.0.0.1:{port}/x"}) is None
        probe = plugin._engine.http_probe("127.0.0.1", port=port)
        assert not probe.get("blocked") and probe["status"] == 200, probe

        # same target, both gates: block
        assert plugin._pre_tool_call(
            "terminal", {"command": "curl http://api.evil.com/x"}) is not None
        assert plugin._engine.tcp_scan("api.evil.com").get("blocked")
    finally:
        srv.shutdown()