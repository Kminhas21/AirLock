import { describe, expect, it, vi } from "vitest";
import { fetchServerInfo, healthUrl, parseServerInfo, signInHelp, UNKNOWN_SERVER } from "./serverInfo";

describe("healthUrl", () => {
  it("is /health on the socket's own host, without the token", () => {
    expect(healthUrl("ws://localhost:8080/ws?token=secret")).toBe("http://localhost:8080/health");
    expect(healthUrl("wss://h.example:8443/ws")).toBe("https://h.example:8443/health");
  });
  it("keeps a path prefix in front of the socket path (reverse proxy)", () => {
    expect(healthUrl("wss://h.example/sentinel/ws")).toBe("https://h.example/sentinel/health");
  });
  it("is null for anything that is not a websocket url", () => {
    for (const u of ["", "nope", "http://x/ws"]) expect(healthUrl(u)).toBeNull();
  });
});

describe("parseServerInfo", () => {
  it("tells identity, shared-token and no-credential servers apart", () => {
    expect(parseServerInfo({ status: "ok", reasons: [], identity: { legacy: false }, demo_agent: { live: true } })).toEqual({ auth: "identity", live: true });
    expect(parseServerInfo({ status: "ok", reasons: [], demo_agent: { live: false } })).toEqual({ auth: "token", live: false });
    expect(parseServerInfo({ status: "degraded", reasons: ["no_credentials"], demo_agent: { live: false } })).toEqual({ auth: "none", live: false });
  });
  it("says unknown (never guesses) for an old server, junk or a wrong type", () => {
    expect(parseServerInfo({ status: "ok", reasons: [] })).toEqual({ auth: "token", live: null });
    for (const b of [null, 3, "x", [], {}, { status: "ok" }]) expect(parseServerInfo(b)).toEqual(UNKNOWN_SERVER);
    expect(parseServerInfo({ status: "ok", reasons: [], demo_agent: { live: "yes" } }).live).toBeNull();
  });
});

describe("fetchServerInfo", () => {
  it("reads the body of a 503 too (an unavailable hub still says what it is)", async () => {
    const f = vi.fn().mockResolvedValue({ json: async () => ({ status: "unavailable", reasons: ["identity_unusable"], identity: { legacy: false, usable: false }, demo_agent: { live: false } }) });
    expect(await fetchServerInfo("ws://h/ws", f)).toEqual({ auth: "identity", live: false });
    expect(f.mock.calls[0][0]).toBe("http://h/health");
  });
  it("never throws: network error, bad JSON, bad url", async () => {
    expect(await fetchServerInfo("ws://h/ws", vi.fn().mockRejectedValue(new Error("down")))).toEqual(UNKNOWN_SERVER);
    expect(await fetchServerInfo("ws://h/ws", vi.fn().mockResolvedValue({ json: async () => { throw new Error("html"); } }))).toEqual(UNKNOWN_SERVER);
    expect(await fetchServerInfo("nope", vi.fn())).toEqual(UNKNOWN_SERVER);
  });
});

describe("signInHelp", () => {
  it("identity mode says who issues the token and names the command", () => {
    expect(signInHelp("identity")).toMatch(/administrator/);
    expect(signInHelp("identity")).toContain("identity_cli add-operator");
  });
  it("a server without credentials, or with a shared token, does not pretend that signing in would work", () => {
    expect(signInHelp("none")).toContain("SENTINEL_WS_TOKEN");
    expect(signInHelp("none")).toContain("SENTINEL_IDENTITY_FILE");
    expect(signInHelp("token")).toContain("VITE_SENTINEL_WS_TOKEN");
  });
});
