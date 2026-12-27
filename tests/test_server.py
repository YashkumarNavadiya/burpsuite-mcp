import json
import os
from unittest.mock import MagicMock, patch
from burpsuite_mcp.server import TOOLS, handle_rpc_request


def test_burp_mocked_rest():
    assert len(TOOLS) == 3
    os.environ["BURP_API_URL"] = "http://127.0.0.1:1337"
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = json.dumps({
        "scan_status": "succeeded",
        "issue_events": [{"issue": {"name": "XSS", "severity": "high", "confidence": "certain", "origin": "https://app.test", "path": "/search"}}],
    }).encode("utf-8")
    mock_resp.headers = {}

    with patch("burpsuite_mcp.server.urllib.request.urlopen", return_value=mock_resp):
        res = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "burp_scan", "arguments": {"action": "scan_issues", "params": {"task_id": "1", "severity": "high"}}}})
        data = json.loads(res["result"]["content"][0]["text"])
        assert data["count"] == 1
        assert data["issues"][0]["name"] == "XSS"
