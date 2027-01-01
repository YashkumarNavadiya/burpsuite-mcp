from __future__ import annotations

import argparse
import json
import logging
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from burpsuite_mcp.http_transport import serve_http

from burpsuite_mcp.oauth_pkce import TokenStore, is_token_expired, login_with_pkce, refresh_access_token

logger = logging.getLogger("burpsuite_mcp")


TOOLS: list[dict[str, Any]] = [
    {
        "name": "burp_status",
        "description": "Check Burp Suite REST API connectivity and issue definitions count",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "burp_scan",
        "description": "Manage scans, configs & issues: start_scan, scan_status, stop_scan, scan_issues, scan_report, list_scan_configs, knowledge_base",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "start_scan",
                        "scan_status",
                        "stop_scan",
                        "scan_issues",
                        "scan_report",
                        "list_scan_configs",
                        "knowledge_base"
                    ]
                },
                "params": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "burp_batch",
        "description": "Execute multiple burp_scan steps in one MCP call",
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object"
                    }
                }
            },
            "required": [
                "steps"
            ]
        }
    },
    {
        "name": "burp_oauth",
        "description": "Manage optional OAuth 2.1 + PKCE SSO authentication for burpsuite-mcp (status, login, logout)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "status",
                        "login",
                        "logout"
                    ],
                    "description": "OAuth action to perform"
                },
                "scope": {
                    "type": "string",
                    "description": "Optional OAuth scopes (defaults to openid profile email)"
                }
            },
            "required": [
                "action"
            ]
        }
    }
]

def _oauth_token_store() -> TokenStore:
    custom = os.environ.get("BURP_OAUTH_TOKEN_FILE", "").strip()
    path = Path(custom).expanduser() if custom else Path.home() / ".config" / "burpsuite-mcp" / "oauth_token.json"
    return TokenStore(path)


def _get_config() -> tuple[str, dict[str, str], ssl.SSLContext]:
    base_url = os.environ.get("BURP_API_URL", "http://127.0.0.1:1337").strip().rstrip("/")
    if not (base_url.startswith("https://") or base_url.startswith("http://")):
        raise ValueError("BURP_API_URL must start with http:// or https://")
    api_key = os.environ.get("BURP_API_KEY", "").strip()
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = api_key
    verify = os.environ.get("BURP_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return base_url, headers, ctx


def _burp_request(path: str, method: str = "GET", payload: dict[str, Any] | None = None) -> tuple[Any, dict[str, str]]:
    base_url, headers, ctx = _get_config()
    url = f"{base_url}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)  # nosec B310 - validated http/https scheme
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:  # nosec B310
            raw = resp.read().decode("utf-8").strip()
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            if not raw:
                return {}, resp_headers
            try:
                return json.loads(raw), resp_headers
            except json.JSONDecodeError:
                return {"text": raw}, resp_headers
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"Burp REST HTTP {exc.code}: {body}") from exc


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "burp_status":
        defs, _ = _burp_request("/v0.1/knowledge_base/issue_definitions")
        return {"connected": True, "issue_definitions": len(defs) if isinstance(defs, list) else 0}

    if name == "burp_scan":
        act = args["action"]
        p = args.get("params", {})
        if act == "start_scan":
            urls = p.get("urls")
            if not urls or not isinstance(urls, list):
                raise ValueError("params.urls must be a non-empty list of target URLs")
            body: dict[str, Any] = {"urls": urls}
            if "scan_configurations" in p:
                body["scan_configurations"] = p["scan_configurations"]
            if "scope" in p:
                body["scope"] = p["scope"]
            _, hdrs = _burp_request("/v0.1/scan", method="POST", payload=body)
            return {"status": "started", "task_id": hdrs.get("location"), "urls": urls}

        if act == "scan_status":
            tid = urllib.parse.quote(str(p["task_id"]), safe="")
            data, _ = _burp_request(f"/v0.1/scan/{tid}")
            return {
                "task_id": p["task_id"],
                "scan_status": data.get("scan_status"),
                "scan_metrics": data.get("scan_metrics"),
                "issue_count": len(data.get("issue_events", [])),
            }

        if act == "stop_scan":
            tid = urllib.parse.quote(str(p["task_id"]), safe="")
            _burp_request(f"/v0.1/scan/{tid}", method="DELETE")
            return {"task_id": p["task_id"], "status": "stopped"}

        if act == "scan_issues":
            tid = urllib.parse.quote(str(p["task_id"]), safe="")
            data, _ = _burp_request(f"/v0.1/scan/{tid}")
            events = data.get("issue_events", [])
            sev = str(p.get("severity", "")).lower()
            issues = []
            for ev in events:
                iss = ev.get("issue", {})
                if sev and str(iss.get("severity", "")).lower() != sev:
                    continue
                issues.append({
                    "name": iss.get("name"),
                    "severity": iss.get("severity"),
                    "confidence": iss.get("confidence"),
                    "origin": iss.get("origin"),
                    "path": iss.get("path"),
                })
            return {"task_id": p["task_id"], "count": len(issues), "issues": issues[:100]}

        if act == "scan_report":
            tid = urllib.parse.quote(str(p["task_id"]), safe="")
            data, _ = _burp_request(f"/v0.1/scan/{tid}")
            events = data.get("issue_events", [])
            by_sev: dict[str, int] = {}
            for ev in events:
                s = str(ev.get("issue", {}).get("severity", "info")).lower()
                by_sev[s] = by_sev.get(s, 0) + 1
            return {"task_id": p["task_id"], "scan_status": data.get("scan_status"), "severity_counts": by_sev, "total_issues": len(events)}

        if act == "list_scan_configs":
            data, _ = _burp_request("/v0.1/scan_configurations")
            return {"configurations": data}

        if act == "knowledge_base":
            defs, _ = _burp_request("/v0.1/knowledge_base/issue_definitions")
            limit = int(p.get("limit", 50))
            return {"total": len(defs), "definitions": defs[:limit]}

        raise ValueError(f"Unknown scan action: {act}")

    if name == "burp_oauth":
        act = args["action"]
        store = _oauth_token_store()
        if act == "status":
            tok = store.load()
            return {
                "has_cached_token": bool(tok and tok.get("access_token")),
                "expired": is_token_expired(tok) if tok else True,
                "oauth_configured": bool(os.environ.get("BURP_OAUTH_CLIENT_ID") and os.environ.get("BURP_OAUTH_AUTH_URL") and os.environ.get("BURP_OAUTH_TOKEN_URL")),
                "token_file": str(store.path),
            }
        if act == "logout":
            store.clear()
            return {"logged_out": True}
        if act == "login":
            cid = os.environ.get("BURP_OAUTH_CLIENT_ID", "").strip()
            aurl = os.environ.get("BURP_OAUTH_AUTH_URL", "").strip()
            turl = os.environ.get("BURP_OAUTH_TOKEN_URL", "").strip()
            if not (cid and aurl and turl):
                raise RuntimeError("Set BURP_OAUTH_CLIENT_ID, BURP_OAUTH_AUTH_URL, and BURP_OAUTH_TOKEN_URL")
            scope = str(args.get("scope") or os.environ.get("BURP_OAUTH_SCOPE") or "openid profile email")
            tok = login_with_pkce(auth_url=aurl, token_url=turl, client_id=cid, scope=scope, store=store)
            return {"logged_in": True, "has_refresh_token": bool(tok.get("refresh_token")), "expires_in": tok.get("expires_in")}
        raise ValueError(f"Unknown oauth action: {act}")

    if name == "burp_batch":
        results = []
        for idx, step in enumerate(args.get("steps", [])):
            tname = step.get("tool", "")
            if tname == "burp_batch":
                raise ValueError("Nested burp_batch not allowed")
            results.append({"step": idx, "tool": tname, "result": _dispatch_tool(tname, step.get("args", {}))})
        return {"completed": len(results), "results": results}

    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "burpsuite-mcp", "version": "0.2.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": [{"name": "triage_scan", "description": "Fetch scan status and high-severity issues from Burp Suite", "arguments": [{"name": "task_id", "required": True}]}]}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": [{"uri": "burp://capabilities", "name": "Burp Suite MCP Capabilities", "mimeType": "application/json"}]}}
    if method == "resources/read":
        uri = str((req.get("params") or {}).get("uri") or "")
        if uri == "burp://capabilities":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps({"tools": [t["name"] for t in TOOLS]})}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource: {uri}"}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP transport instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="burpsuite-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
