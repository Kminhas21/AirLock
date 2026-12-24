import { expect, it } from "vitest";
import { mcpClientConfig, proxyBackendUrl, proxyConfig, suggestAgentName } from "./connectAgent";

it("the agent's address is this hub's /proxy/ws, and the page's token never reaches a snippet", () => {
  expect(proxyBackendUrl("wss://hub.example/inbox/ws")).toBe("wss://hub.example/proxy/ws");
  const all = proxyConfig("ws://localhost:8080/inbox/ws?token=s3cret", "agent-1") + mcpClientConfig("token") + mcpClientConfig("identity");
  expect(all).toContain("ws://localhost:8080/proxy/ws");
  expect(all).not.toContain("s3cret");
  expect(all).not.toContain("token=");
});
it("suggests a name the hub accepts, not the same one every time (two live agents with one name are refused)", () => {
  expect(suggestAgentName(() => 0)).toBe("agent-0000");
  expect(suggestAgentName(() => 0.99999)).toBe("agent-ffff");
});
it("names the variable this server's mode uses", () => {
  const env = (a: "identity" | "token") => Object.keys(JSON.parse(mcpClientConfig(a)).mcpServers.sentinel.env);
  expect(env("identity")).toEqual(["PYTHONPATH", "SENTINEL_AGENT_TOKEN"]);
  expect(env("token")).toEqual(["PYTHONPATH", "SENTINEL_WS_TOKEN"]);
});
