# lados-mcp

Blind-metadata MCP server for **Lados MCP** (`com.lados.mcp`).

Connects to the local HTTP bridge (`127.0.0.1:18766`) exposed by the **Lados MCP** desktop build so an LLM agent can list, search, edit metadata (including `notes`), and organize folders/entries **without ever seeing or overwriting passwords or protected custom fields**.

## Build & Test

```bash
npm install
npm run build
npm test
```

## Example `mcp.json` (WSL2)

```json
{
  "mcpServers": {
    "lados": {
      "command": "node",
      "args": ["/home/pllurba/personal/lados/mcp-server/dist/index.js"],
      "env": {
        "LADOS_MCP_URL": "http://127.0.0.1:18766",
        "LADOS_SETTINGS_PATH": "/mnt/c/Users/Pau Addvalora/AppData/Roaming/com.lados.mcp/settings.json"
      }
    }
  }
}
```

> If you prefer passing the token explicitly instead of `LADOS_SETTINGS_PATH`, set `LADOS_MCP_TOKEN` to the `mcpToken` value from `settings.json`.
>
> **WSL2 note**: Ensure `networkingMode=mirrored` is enabled in `C:\Users\<YourUser>\.wslconfig` so WSL2 reaches Windows `127.0.0.1:18766` directly (or launch `node.exe` on Windows via WSL interop).
