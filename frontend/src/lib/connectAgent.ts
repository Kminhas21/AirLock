// connectAgent.ts — the copyable snippets of "Connect an agent": the proxy's config and the MCP client's entry, for THIS server.

import type { ServerAuth } from "./serverInfo";

/** The hub address agents use, from the Inbox socket's URL. The query (it can carry the shared token) is dropped. */
export function proxyBackendUrl(inboxUrl: string): string {
  return inboxUrl.split("?")[0].replace(/\/inbox\/ws$/, "/proxy/ws");
}

/** The hub refuses two live agents with one name, so every page load suggests another one. */
export function suggestAgentName(random: () => number = Math.random): string {
  return `agent-${Math.floor(random() * 0x10000).toString(16).padStart(4, "0")}`;
}

export function proxyConfig(inboxUrl: string, agentName: string): string {
  return JSON.stringify(
    {
      session_id: agentName,
      backend: proxyBackendUrl(inboxUrl),
      servers: { files: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/a/folder"] } },
    },
    null,
    2,
  );
}

/** Never a real credential: the page only says which one goes there. */
export function tokenVariable(auth: ServerAuth): { name: string; placeholder: string; help: string } {
  if (auth === "identity") {
    return {
      name: "SENTINEL_AGENT_TOKEN",
      placeholder: "<this agent's token>",
      help: "An administrator creates the agent's token in the server's server/ folder: python -m identity_cli add-agent <agent name> --tenant <team> --file identity.json",
    };
  }
  return { name: "SENTINEL_WS_TOKEN", placeholder: "<the server's SENTINEL_WS_TOKEN>", help: "Use the same SENTINEL_WS_TOKEN the server was started with." };
}

export function mcpClientConfig(auth: ServerAuth): string {
  const t = tokenVariable(auth);
  return JSON.stringify(
    {
      mcpServers: {
        sentinel: {
          command: "python",
          args: ["-m", "sentinel_proxy", "--config", "/path/to/proxy.json"],
          env: { PYTHONPATH: "/path/to/AirLock", [t.name]: t.placeholder },
        },
      },
    },
    null,
    2,
  );
}
