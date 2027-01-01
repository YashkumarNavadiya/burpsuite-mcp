# burpsuite-mcp

[![Burpsuite MCP server](https://mcprush.com/badge/burp-suite-mcp/card.svg)](https://mcprush.com/to/burp-suite-mcp?ref=badge)

[![PyPI](https://img.shields.io/pypi/v/burpsuite-mcp.svg)](https://pypi.org/project/burpsuite-mcp/) [![CI](https://github.com/YashkumarNavadiya/burpsuite-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/burpsuite-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient, zero-dependency Model Context Protocol (MCP) server for Burp Suite Professional & Enterprise REST API

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).
- **Token-first + optional Enterprise SSO** — works immediately with static API tokens, with optional OAuth 2.1 + PKCE (`0600` local token cache).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "burpsuite": {
      "command": "uvx",
      "args": [
        "burpsuite-mcp"
      ],
      "env": {
        "BURP_API_KEY": "your-burp-api-key",
        "BURP_API_URL": "your-burp-api-url"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install burpsuite-mcp
burpsuite-mcp           # stdio (default)
burpsuite-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (4)

| Tool | Description | Parameters |
|---|---|---|
| `burp_status` | Check Burp Suite REST API connectivity and issue definitions count | — |
| `burp_scan` | Manage scans, configs & issues: start_scan, scan_status, stop_scan, scan_issues, scan_report, list_scan_configs, knowledge_base | `action`*, `params` |
| `burp_batch` | Execute multiple burp_scan steps in one MCP call | `steps`* |
| `burp_oauth` | Manage optional OAuth 2.1 + PKCE SSO authentication for burpsuite-mcp (status, login, logout) | `action`*, `scope` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `BURP_API_KEY` | No | Yes | Configuration value for BURP_API_KEY |
| `BURP_API_URL` | No | No | Configuration value for BURP_API_URL |
| `BURP_VERIFY_SSL` | No | No | Configuration value for BURP_VERIFY_SSL |
| `BURP_OAUTH_CLIENT_ID` | No | No | OAuth 2.1 + PKCE client ID for optional SSO login |
| `BURP_OAUTH_AUTH_URL` | No | No | OAuth 2.1 authorization endpoint URL |
| `BURP_OAUTH_TOKEN_URL` | No | No | OAuth 2.1 token endpoint URL |
| `BURP_OAUTH_TOKEN` | No | Yes | Direct OAuth Bearer token (optional) |

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you configure your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export BURPSUITE_OAUTH_CLIENT_ID="your-public-client-id"
export BURPSUITE_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export BURPSUITE_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export BURPSUITE_OAUTH_SCOPE="openid profile email"  # optional
```

Then invoke the `burpsuite_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are cached locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token via `BURPSUITE_OAUTH_TOKEN`.

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/burpsuite-mcp -->
