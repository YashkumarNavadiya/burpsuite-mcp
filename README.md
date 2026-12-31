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
