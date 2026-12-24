import { expect, it } from "vitest";
import { mcpClientConfig, proxyBackendUrl, proxyConfig } from "./connectAgent";

it("the agent's address is this hub's /proxy/ws, and the page's token never reaches a snippet", () => {
  expect(proxyBackendUrl("wss://hub.example/inbox/ws")).toBe("wss://hub.example/proxy/ws");
  const all = proxyConfig("ws://localhost:8080/inbox/ws?token=s3cret") + mcpClientConfig("token") + mcpClientConfig("identity");
  expect(all).toContain("ws://localhost:8080/proxy/ws");
  expect(all).not.toContain("s3cret");
  expect(all).not.toContain("token=");
});
it("names the variable this server's mode uses", () => {
  const env = (a: "identity" | "token") => Object.keys(JSON.parse(mcpClientConfig(a)).mcpServers.sentinel.env);
  expect(env("identity")).toEqual(["PYTHONPATH", "SENTINEL_AGENT_TOKEN"]);
  expect(env("token")).toEqual(["PYTHONPATH", "SENTINEL_WS_TOKEN"]);
});
