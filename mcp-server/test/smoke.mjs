import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

test("lados-mcp talks to blind-metadata bridge and reads token from settings.json", async () => {
  const token = "test-mcp-token-1234567890";
  const dir = mkdtempSync(join(tmpdir(), "lados-mcp-test-"));
  const settingsPath = join(dir, "settings.json");
  writeFileSync(settingsPath, JSON.stringify({ mcpToken: token }), "utf8");

  const received = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      if (req.headers["x-lados-mcp-token"] !== token) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "not paired" }));
        return;
      }
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      const body = bodyStr ? JSON.parse(bodyStr) : null;
      received.push({ method: req.method, url: req.url, body });

      res.writeHead(200, { "Content-Type": "application/json" });
      if (req.method === "GET" && req.url === "/v1/status") {
        res.end(JSON.stringify({ state: "unlocked", bridge: "lados-mcp", version: 1 }));
      } else if (req.method === "POST" && req.url?.endsWith("/metadata")) {
        res.end(
          JSON.stringify({
            changed: true,
            entry: {
              id: "11111111-1111-4111-8111-111111111111",
              title: body.title,
              notes: body.notes,
              url: body.url,
              hasPassword: true,
            },
          })
        );
      } else {
        res.end(JSON.stringify({ ok: true }));
      }
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ["dist/index.js"],
    cwd: process.cwd(),
    env: {
      ...process.env,
      LADOS_MCP_URL: `http://127.0.0.1:${port}`,
      LADOS_SETTINGS_PATH: settingsPath,
    },
  });

  const client = new Client({ name: "smoke-test", version: "1.0.0" });
  try {
    await client.connect(transport);
    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name);
    assert.ok(names.includes("lados_status"));
    assert.ok(names.includes("lados_list_vault"));
    assert.ok(names.includes("lados_update_entry_metadata"));
    assert.ok(!names.some((n) => n.includes("delete") || n.includes("reveal")));

    const statusRes = await client.callTool({ name: "lados_status", arguments: {} });
    const statusJson = JSON.parse(statusRes.content[0].text);
    assert.equal(statusJson.state, "unlocked");

    const updateRes = await client.callTool({
      name: "lados_update_entry_metadata",
      arguments: {
        id: "11111111-1111-4111-8111-111111111111",
        title: "GitHub Work",
        url: null,
        notes: "Updated via MCP",
      },
    });
    const updateJson = JSON.parse(updateRes.content[0].text);
    assert.equal(updateJson.changed, true);
    assert.equal(updateJson.entry.title, "GitHub Work");
    assert.equal(updateJson.entry.notes, "Updated via MCP");
    assert.equal(updateJson.entry.url, null);

    const lastReq = received.at(-1);
    assert.deepEqual(lastReq.body, {
      title: "GitHub Work",
      url: null,
      notes: "Updated via MCP",
    });
  } finally {
    await client.close();
    await new Promise((resolve) => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});
