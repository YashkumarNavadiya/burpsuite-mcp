# burpsuite-mcp

[![Burp Suite MCP server](https://mcprush.com/badge/burp-suite-mcp/card.svg)](https://mcprush.com/to/burp-suite-mcp?ref=badge)

[![CI](https://github.com/YashkumarNavadiya/burpsuite-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/burpsuite-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Token-efficient, zero-dependency **MCP server for Burp Suite Pro & Enterprise REST API** — start scans, poll progress, filter discovered issues by severity, and inspect knowledge base definitions.

## Installation
```json
{
  "mcpServers": {
    "burpsuite": {
      "command": "uvx",
      "args": ["burpsuite-mcp"],
      "env": {
        "BURP_API_URL": "http://127.0.0.1:1337",
        "BURP_API_KEY": "your-api-key"
      }
    }
  }
}
```

## License
MIT — see [LICENSE](LICENSE).

---

*Independent community MCP server; not affiliated with PortSwigger Ltd.*

<!-- mcp-name: io.github.YashkumarNavadiya/burpsuite-mcp -->

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you already set your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export BURP_OAUTH_CLIENT_ID="your-public-client-id"
export BURP_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export BURP_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export BURP_OAUTH_SCOPE="openid profile email"  # optional
```

Then run the `burp_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are stored locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token directly via `BURP_OAUTH_TOKEN`.
