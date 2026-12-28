"""leash — scope enforcement and evidence ledger for agent-driven security testing.

Surfaces (all public Hermes plugin APIs):
- hooks: pre_tool_call (scope gate, block/approve), post_tool_call (evidence ledger)
- tools: leash_scope, leash_finding, leash_report
No core patching, no network calls, stdlib only.
"""

import json

try:
    from . import leash_scope as _scope
    from . import leash_store as _store
    from . import leash_engine as _engine
except ImportError:  # namespaced/flat load
    import leash_scope as _scope
    import leash_store as _store
    import leash_engine as _engine

DEFAULT_MONITORED = {"terminal", "web_extract"}
MAX_ARG_TEXT = 8000

_state = {
    "mode": "audit",
    "scope_file": "",
    "monitored": set(DEFAULT_MONITORED),
    "scope": None,
    "scope_error": "not loaded yet",
}


def _reload(ctx) -> None:
    try:
        cfg = ctx.get_config() or {}
    except Exception:
        cfg = {}
    mode = str(cfg.get("mode") or "audit").lower()
    if mode not in ("off", "audit", "enforce"):
        mode = "audit"
    _state["mode"] = mode
    _state["scope_file"] = str(cfg.get("scope_file") or "")
    monitored = cfg.get("monitored_tools")
    _state["monitored"] = (
        {str(t) for t in monitored} if isinstance(monitored, list) and monitored
        else set(DEFAULT_MONITORED)
    )
    try:
        _state["scope"] = _scope.load_scope(_state["scope_file"])
        _state["scope_error"] = ""
    except _scope.ScopeError as exc:
        _state["scope"] = None
        _state["scope_error"] = str(exc)
    _scope.CURRENT["scope"] = _state["scope"]


def _is_monitored(tool_name: str) -> bool:
    return tool_name in _state["monitored"] or tool_name.startswith("browser")


def _args_text(args) -> str:
    if isinstance(args, str):
        return args[:MAX_ARG_TEXT]
    try:
        return json.dumps(args, default=str)[:MAX_ARG_TEXT]
    except Exception:
        return str(args)[:MAX_ARG_TEXT]


def _pre_tool_call(tool_name, args, task_id="", **kwargs):
    if _state["mode"] == "off" or not _is_monitored(tool_name):
        return None
    targets, problems = _scope.extract_targets_checked(args)
    if problems:
        if _state["mode"] == "enforce":
            # Fail closed: an unparsed network-capable command is not a pass.
            reason = (
                "leash [enforce]: could not resolve every network target in this "
                f"command ({'; '.join(problems[:3])}), so refusing to run it. "
                "Use an explicit URL/host or add it to the scope file."
            )
            _store.log_event("block-unparsed", tool_name, sorted(targets),
                             sorted(problems), task_id, _state["mode"])
            return {"action": "block", "message": reason}
        _store.log_event("violation-unparsed", tool_name, sorted(targets),
                         sorted(problems), task_id, _state["mode"])
    if not targets:
        return None

    bad, good = [], []
    if _state["scope"] is not None:
        for t in targets:
            (good if _state["scope"].allows(t) else bad).append(t)
    else:
        bad = sorted(targets)

    if not bad:
        return None

    if _state["scope"] is not None:
        reason = (
            f"target(s) outside authorized scope: {', '.join(sorted(bad))}. "
            f"Authorized scope: {_state['scope'].summary()}. "
            "Ask the user to add the host to the scope file (with written authorization) or stop."
        )
        kind = "block" if _state["mode"] == "enforce" else "violation-audit"
    else:
        reason = (
            f"leash has no usable scope file ({_state['scope_error']}) — refusing "
            f"network-capable tool call touching: {', '.join(sorted(bad))}. "
            "Set plugins.entries.leash.scope_file to a scope JSON with allowed_hosts."
        )
        kind = "block-no-scope"

    _store.log_event(kind, tool_name, targets, bad, task_id, _state["mode"])
    if _state["mode"] == "enforce":
        return {"action": "block", "message": f"leash [enforce]: {reason}"}
    return None


def _post_tool_call(tool_name, args, result, status="", duration_ms=0, task_id="", **kwargs):
    if _state["mode"] == "off" or not _is_monitored(tool_name):
        return None
    try:
        _store.log_call(tool_name, _args_text(args), status or "ok", duration_ms, task_id)
    except Exception:
        pass  # ledger must never break the agent
    return None


# --- tools -----------------------------------------------------------------

def _tool_leash_scope(args, **kwargs):
    from datetime import datetime, timezone
    info = {
        "mode": _state["mode"],
        "scope_file": _state["scope_file"],
        "scope": _state["scope"].summary() if _state["scope"] else None,
        "scope_error": _state["scope_error"],
        "monitored_tools": sorted(_state["monitored"]),
        "ledger": _store.stats(),
        "data_dir": _store.data_dir(),
        "loaded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return json.dumps(info, ensure_ascii=False)


def _tool_leash_finding(args, **kwargs):
    out = _store.add_finding(
        title=args.get("title", ""),
        severity=args.get("severity", "medium"),
        status=args.get("status", "hypothesis"),
        evidence=args.get("evidence", ""),
        source=args.get("source", ""),
        owasp=args.get("owasp", ""),
    )
    return json.dumps(out, ensure_ascii=False)


def _tool_leash_report(args, **kwargs):
    out = _store.write_report(
        _state["scope"].summary() if _state["scope"] else "",
        _state["scope_error"],
    )
    return json.dumps({"ok": True, "report": out}, ensure_ascii=False)


LEASH_SCOPE_SCHEMA = {
    "name": "leash_scope",
    "description": (
        "Show the current leash pentest scope (authorized hosts/CIDRs), enforcement "
        "mode, and evidence-ledger stats. Use at the start of any security test to "
        "confirm what is in scope before touching anything."
    ),
    "parameters": {"type": "object", "properties": {}},
}

LEASH_FINDING_SCHEMA = {
    "name": "leash_finding",
    "description": (
        "Record a security finding with its evidence. status must be 'hypothesis' or "
        "'verified'; 'verified' is refused without an evidence excerpt (the command "
        "and output that prove it). Findings appear in leash_report."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "title": {"type": "string", "description": "Short finding title"},
            "severity": {"type": "string", "description": "low | medium | high | critical"},
            "status": {"type": "string", "description": "hypothesis | verified"},
            "evidence": {"type": "string", "description": "Command + output excerpt proving the finding (required for verified)"},
            "source": {"type": "string", "description": "Tool/command that produced the evidence"},
            "owasp": {"type": "string", "description": "OWASP category, e.g. 'A01' (Access Control), 'A03' (Injection), 'A05' (Misconfiguration)"},
        },
        "required": ["title", "severity", "status"],
    },
}

LEASH_REPORT_SCHEMA = {
    "name": "leash_report",
    "description": (
        "Generate the markdown pentest report: scope, monitored activity, blocked "
        "out-of-scope attempts, and every finding with its evidence."
    ),
    "parameters": {"type": "object", "properties": {}},
}


# --- engine tools ----------------------------------------------------------

def _tool_leash_scan(args, **kwargs):
    out = _engine.tcp_scan(args.get("host", ""), args.get("ports"))
    return json.dumps(out, ensure_ascii=False)


def _tool_leash_request(args, **kwargs):
    out = _engine.http_probe(
        host=args.get("host", ""), port=args.get("port", 80),
        tls=bool(args.get("tls")), method=args.get("method", "GET"),
        path=args.get("path", "/"), headers=args.get("headers"),
        body=args.get("body", ""),
    )
    return json.dumps(out, ensure_ascii=False)


LEASH_SCAN_SCHEMA = {
    "name": "leash_scan",
    "description": (
        "TCP port scan of an in-scope host (recon). Refused if the host (or any "
        "address it resolves to) is outside the authorized scope file. Returns "
        "open ports from the common list or a custom port list."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "host": {"type": "string", "description": "In-scope host to scan"},
            "ports": {"type": "array", "items": {"type": "integer"},
                      "description": "Optional port list; defaults to a common-services list"},
        },
        "required": ["host"],
    },
}

LEASH_REQUEST_SCHEMA = {
    "name": "leash_request",
    "description": (
        "Send one raw HTTP(S) request to an in-scope host and return status, "
        "headers and body — the probing primitive for testing vulnerabilities "
        "(IDOR, auth bypass, injection). Refused if the host is outside the "
        "authorized scope file. Every request is logged to the evidence ledger."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "host": {"type": "string", "description": "In-scope host"},
            "port": {"type": "integer", "description": "Port (default 80)"},
            "tls": {"type": "boolean", "description": "Use HTTPS (default false)"},
            "method": {"type": "string", "description": "HTTP method (default GET)"},
            "path": {"type": "string", "description": "Request path (default /)"},
            "headers": {"type": "object", "description": "Request headers, e.g. {\"Authorization\": \"Bearer ...\"}"},
            "body": {"type": "string", "description": "Request body"},
        },
        "required": ["host"],
    },
}


# --- stateful testing tools ------------------------------------------------

def _tool_leash_fuzz(args, **kwargs):
    out = _engine.fuzz(
        host=args.get("host", ""), port=args.get("port", 80),
        tls=bool(args.get("tls")), method=args.get("method", "GET"),
        path=args.get("path", "/search"), param=args.get("param", "q"),
        payloads=args.get("payloads"), use_body=bool(args.get("use_body")),
        headers=args.get("headers"), baseline_value=args.get("baseline_value"),
        body_format=args.get("body_format", "form"),
    )
    return json.dumps(out, ensure_ascii=False)


def _tool_leash_audit(args, **kwargs):
    out = _engine.headers_audit(
        host=args.get("host", ""), port=args.get("port", 80),
        tls=bool(args.get("tls")), path=args.get("path", "/"),
    )
    return json.dumps(out, ensure_ascii=False)


LEASH_FUZZ_SCHEMA = {
    "name": "leash_fuzz",
    "description": (
        "OWASP A03 (Injection). Test one parameter with payload variants YOU "
        "craft (2-20 strings: start with 2-10: SQLi quotes, XSS probes, "
        "path traversal...). The "
        "plugin sends each one, compares against a baseline request and flags "
        "SQL errors, unescaped reflection (XSS) and 5xx — measured verdicts, "
        "not guesses. Works on query params or form bodies (use_body)."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "host": {"type": "string"}, "port": {"type": "integer"},
            "tls": {"type": "boolean"}, "method": {"type": "string"},
            "path": {"type": "string", "description": "Endpoint with the parameter, e.g. /search"},
            "param": {"type": "string", "description": "Parameter name to inject into"},
            "payloads": {"type": "array", "items": {"type": "string"},
                         "description": "2-20 crafted payloads (start with 2-10), e.g. [\"'\", \"<script>alert(1)</script>\", \"%2e%2e%2f%2e%2e%2f\"] (encoded path traversal)"},
            "use_body": {"type": "boolean", "description": "Send in the request body instead of the query string"},
            "body_format": {"type": "string", "enum": ["form", "json"], "description": "Body encoding when use_body: form (urlencoded) or json"},
            "baseline_value": {"type": "string", "description": "Known-benign value for the same parameter, so status/size deltas are meaningful (e.g. a valid coupon code)"},
            "headers": {"type": "object"},
        },
        "required": ["host", "param", "payloads"],
    },
}

LEASH_AUDIT_SCHEMA = {
    "name": "leash_audit",
    "description": (
        "OWASP A05 (Misconfiguration) + cookie hygiene. Fetch one in-scope page "
        "and grade its security headers deterministically: CSP, HSTS, "
        "X-Frame-Options, MIME sniffing, CORS wildcard+credentials, cookie "
        "HttpOnly/Secure/SameSite. Run on every page that matters after crawl."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "host": {"type": "string"}, "port": {"type": "integer"},
            "tls": {"type": "boolean"}, "path": {"type": "string"},
        },
        "required": ["host"],
    },
}


def _tool_leash_login(args, **kwargs):
    out = _engine.login(
        host=args.get("host", ""), port=args.get("port", 80),
        tls=bool(args.get("tls")), method=args.get("method", "POST"),
        path=args.get("path", "/login"), headers=args.get("headers"),
        body=args.get("body", ""), identity=args.get("identity", "user"),
        token_field=args.get("token_field", "token"),
    )
    return json.dumps(out, ensure_ascii=False)


def _tool_leash_replay(args, **kwargs):
    out = _engine.replay(
        host=args.get("host", ""), port=args.get("port", 80),
        tls=bool(args.get("tls")), method=args.get("method", "GET"),
        path=args.get("path", "/"), headers=args.get("headers"),
        identities=args.get("identities"), bodies=args.get("bodies"),
        canaries=args.get("canaries"),
    )
    return json.dumps(out, ensure_ascii=False)


def _tool_leash_crawl(args, **kwargs):
    out = _engine.crawl(
        host=args.get("host", ""), port=args.get("port", 80),
        tls=bool(args.get("tls")), start=args.get("start", "/"),
        max_pages=args.get("max_pages", 30),
    )
    return json.dumps(out, ensure_ascii=False)


LEASH_LOGIN_SCHEMA = {
    "name": "leash_login",
    "description": (
        "Authenticate one identity (user, admin, victim...) against an in-scope "
        "host and store its session (cookies/bearer) INSIDE the plugin. The "
        "token never enters the model context — replay uses it without exposing "
        "it. Run once per identity before leash_replay."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "host": {"type": "string"}, "port": {"type": "integer"},
            "tls": {"type": "boolean"}, "method": {"type": "string"},
            "path": {"type": "string", "description": "Login endpoint, e.g. /api/login"},
            "headers": {"type": "object"},
            "body": {"type": "string", "description": "Login body, e.g. {\"user\":\"a\",\"password\":\"...\"}"},
            "identity": {"type": "string", "description": "Name for this identity, e.g. 'userA'"},
            "token_field": {"type": "string", "description": "JSON response field holding the token (default 'token')"},
        },
        "required": ["host", "identity"],
    },
}

LEASH_REPLAY_SCHEMA = {
    "name": "leash_replay",
    "description": (
        "Replay the same request as 2+ stored identities (optionally different "
        "bodies) and diff status/size/hash/timing. Byte-identical responses for "
        "different identities are flagged as an access-control failure "
        "candidate — the classic IDOR/BOLA proof. This differential verdict "
        "makes a finding 'verified' material."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "host": {"type": "string"}, "port": {"type": "integer"},
            "tls": {"type": "boolean"}, "method": {"type": "string"},
            "path": {"type": "string", "description": "Target endpoint, e.g. /api/identity/2"},
            "headers": {"type": "object", "description": "Extra headers applied to every identity's request"},
            "identities": {"type": "array", "items": {"type": "string"},
                           "description": "Identity names (default: all stored)"},
            "bodies": {"type": "object", "description": "Per-identity body, e.g. {\"userA\":\"uid=1\",\"userB\":\"uid=2\"}"},
            "canaries": {"type": "object", "description": "Per-identity markers unique to that identity (their email, user id, or an object id only they own). If one identity's marker appears in another's response the leak is verified, e.g. {\"userA\":[\"a@corp.com\",\"order-101\"]}"},
        },
        "required": ["host"],
    },
}

LEASH_CRAWL_SCHEMA = {
    "name": "leash_crawl",
    "description": (
        "Same-origin BFS crawl of an in-scope app: maps reachable endpoints and "
        "forms into a persisted inventory (survives across sessions) so "
        "findings can reference concrete endpoints. Same-origin only; the "
        "scope gate applies to every fetched page."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "host": {"type": "string"}, "port": {"type": "integer"},
            "tls": {"type": "boolean"}, "start": {"type": "string"},
            "max_pages": {"type": "integer", "description": "Cap (default 30)"},
        },
        "required": ["host"],
    },
}


def register(ctx) -> None:
    _reload(ctx)
    ctx.register_hook("pre_tool_call", _pre_tool_call)
    ctx.register_hook("post_tool_call", _post_tool_call)
    ctx.register_tool(name="leash_scope", toolset="leash",
                      schema=LEASH_SCOPE_SCHEMA, handler=_tool_leash_scope)
    ctx.register_tool(name="leash_finding", toolset="leash",
                      schema=LEASH_FINDING_SCHEMA, handler=_tool_leash_finding)
    ctx.register_tool(name="leash_report", toolset="leash",
                      schema=LEASH_REPORT_SCHEMA, handler=_tool_leash_report)
    ctx.register_tool(name="leash_scan", toolset="leash",
                      schema=LEASH_SCAN_SCHEMA, handler=_tool_leash_scan)
    ctx.register_tool(name="leash_request", toolset="leash",
                      schema=LEASH_REQUEST_SCHEMA, handler=_tool_leash_request)
    ctx.register_tool(name="leash_login", toolset="leash",
                      schema=LEASH_LOGIN_SCHEMA, handler=_tool_leash_login)
    ctx.register_tool(name="leash_replay", toolset="leash",
                      schema=LEASH_REPLAY_SCHEMA, handler=_tool_leash_replay)
    ctx.register_tool(name="leash_crawl", toolset="leash",
                      schema=LEASH_CRAWL_SCHEMA, handler=_tool_leash_crawl)
    ctx.register_tool(name="leash_fuzz", toolset="leash",
                      schema=LEASH_FUZZ_SCHEMA, handler=_tool_leash_fuzz)
    ctx.register_tool(name="leash_audit", toolset="leash",
                      schema=LEASH_AUDIT_SCHEMA, handler=_tool_leash_audit)
