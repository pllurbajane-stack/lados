import { readFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const DEFAULT_BASE_URL = "http://127.0.0.1:18766";

function getBaseUrl(): string {
  return (process.env.LADOS_MCP_URL?.trim() || DEFAULT_BASE_URL).replace(/\/+$/, "");
}

function getToken(): string {
  const direct = process.env.LADOS_MCP_TOKEN?.trim();
  if (direct) {
    return direct;
  }
  const settingsPath = process.env.LADOS_SETTINGS_PATH?.trim();
  if (settingsPath) {
    let raw: string;
    try {
      raw = readFileSync(settingsPath, "utf8");
    } catch (error) {
      throw new Error(
        `Could not read Lados settings at LADOS_SETTINGS_PATH (${settingsPath}): ${(error as Error).message}`
      );
    }
    const parsed = JSON.parse(raw) as { mcpToken?: unknown };
    if (typeof parsed.mcpToken === "string" && parsed.mcpToken.trim().length > 0) {
      return parsed.mcpToken.trim();
    }
    throw new Error(
      `No "mcpToken" found in ${settingsPath}. Open Lados MCP at least once so it generates one.`
    );
  }
  throw new Error(
    "Missing MCP authentication: set LADOS_MCP_TOKEN or LADOS_SETTINGS_PATH in the MCP server environment."
  );
}

async function callBridge(
  method: "GET" | "POST",
  path: string,
  body?: unknown
): Promise<unknown> {
  const url = `${getBaseUrl()}${path}`;
  const token = getToken();
  const headers: Record<string, string> = {
    "X-Lados-Mcp-Token": token,
  };
  let payload: string | undefined;
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }

  let response: Response;
  try {
    response = await fetch(url, {
      method,
      headers,
      body: payload,
      signal: AbortSignal.timeout(5000),
    });
  } catch (error) {
    throw new Error(
      `Could not reach Lados MCP bridge at ${getBaseUrl()}: ${(error as Error).message}. ` +
        "Make sure Lados MCP is running on Windows and reachable from WSL2."
    );
  }

  const text = await response.text();
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }

  if (!response.ok) {
    const errMsg =
      typeof data === "object" && data !== null && "error" in data
        ? String((data as { error: unknown }).error)
        : `HTTP ${response.status}`;
    throw new Error(`Lados MCP bridge returned ${response.status}: ${errMsg}`);
  }

  return data;
}

function asTextResult(data: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }],
  };
}

const iconSchema = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("builtin"), value: z.string().min(1) }),
  z.object({ kind: z.literal("custom"), value: z.string().uuid() }),
]);

const server = new McpServer({
  name: "lados-mcp",
  version: "0.1.0",
});

server.tool(
  "lados_status",
  "Check whether Lados MCP is running and whether a vault is unlocked, locked, or closed.",
  {},
  async () => asTextResult(await callBridge("GET", "/v1/status"))
);

server.tool(
  "lados_list_vault",
  "List all folders and entry summaries in the currently unlocked Lados vault. Never returns passwords or protected custom fields.",
  {},
  async () => asTextResult(await callBridge("GET", "/v1/vault"))
);

server.tool(
  "lados_search_entries",
  "Search entries by text across titles, usernames, URLs, notes, and non-protected custom fields. Never searches or returns passwords.",
  {
    query: z.string().describe("Search query string"),
  },
  async ({ query }) =>
    asTextResult(await callBridge("GET", `/v1/search?q=${encodeURIComponent(query)}`))
);

server.tool(
  "lados_get_entry",
  "Get full non-secret details for a single entry (title, username, URL, notes, folder path, non-protected custom fields). Never returns passwords or protected field values.",
  {
    id: z.string().uuid().describe("Entry UUID"),
  },
  async ({ id }) => asTextResult(await callBridge("GET", `/v1/entries/${id}`))
);

server.tool(
  "lados_update_entry_metadata",
  "Update non-secret metadata fields on an entry (title, username, url, notes, expirationDate, icon). Preserves the password, protected custom fields, and history intact.",
  {
    id: z.string().uuid().describe("Entry UUID"),
    title: z.string().min(1).optional().describe("New entry title"),
    username: z.string().optional().describe("New username"),
    url: z.string().nullable().optional().describe("New URL, or null to clear"),
    notes: z.string().nullable().optional().describe("New notes, or null to clear"),
    expirationDate: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/)
      .nullable()
      .optional()
      .describe("Expiration date in YYYY-MM-DD format, or null to clear"),
    icon: iconSchema.nullable().optional().describe("Builtin or custom icon, or null to clear"),
  },
  async ({ id, title, username, url, notes, expirationDate, icon }) => {
    const patch: Record<string, unknown> = {};
    if (title !== undefined) patch.title = title;
    if (username !== undefined) patch.username = username;
    if (url !== undefined) patch.url = url;
    if (notes !== undefined) patch.notes = notes;
    if (expirationDate !== undefined) patch.expirationDate = expirationDate;
    if (icon !== undefined) patch.icon = icon;
    return asTextResult(await callBridge("POST", `/v1/entries/${id}/metadata`, patch));
  }
);

server.tool(
  "lados_move_entry",
  "Move an entry into a folder (or pass null for folderId to move it to the vault root).",
  {
    id: z.string().uuid().describe("Entry UUID"),
    folderId: z.string().uuid().nullable().describe("Destination folder UUID, or null for root"),
  },
  async ({ id, folderId }) =>
    asTextResult(await callBridge("POST", `/v1/entries/${id}/move`, { folderId }))
);

server.tool(
  "lados_create_folder",
  "Create a new folder in the unlocked Lados vault.",
  {
    name: z.string().min(1).describe("Folder name"),
    parentId: z
      .string()
      .uuid()
      .nullable()
      .optional()
      .describe("Parent folder UUID, or null/omitted for top-level"),
    icon: iconSchema.nullable().optional().describe("Optional folder icon"),
  },
  async ({ name, parentId = null, icon = null }) =>
    asTextResult(await callBridge("POST", "/v1/folders", { name, parentId, icon }))
);

server.tool(
  "lados_update_folder",
  "Rename a folder or update its icon.",
  {
    id: z.string().uuid().describe("Folder UUID"),
    name: z.string().min(1).describe("New folder name"),
    icon: iconSchema.nullable().optional().describe("Optional folder icon"),
  },
  async ({ id, name, icon = null }) =>
    asTextResult(await callBridge("POST", `/v1/folders/${id}`, { name, icon }))
);

server.tool(
  "lados_move_folder",
  "Move a folder under another parent folder (or pass null for parentId to move it to the top level).",
  {
    id: z.string().uuid().describe("Folder UUID"),
    parentId: z.string().uuid().nullable().describe("New parent folder UUID, or null for top-level"),
  },
  async ({ id, parentId }) =>
    asTextResult(await callBridge("POST", `/v1/folders/${id}/move`, { parentId }))
);

const transport = new StdioServerTransport();
await server.connect(transport);
