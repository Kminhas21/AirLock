// serverInfo.ts — what the UI may know about the server BEFORE anyone signs in or runs anything (from the public GET /health):
// how it authenticates people and whether a live demo-agent run is possible. Only hints for wording and defaults: the server
// still decides everything, and an unreadable /health means "unknown", never a guess that blocks the user.

export type ServerAuth = "identity" | "token" | "none" | "unknown";

export interface ServerInfo {
  auth: ServerAuth;
  /** false: no model is configured (only the recorded demo can run); null: the server did not say. */
  live: boolean | null;
}

export const UNKNOWN_SERVER: ServerInfo = { auth: "unknown", live: null };

/** ws(s)://host/prefix/ws?token=... -> http(s)://host/prefix/health (the token is dropped: the public view is enough). */
export function healthUrl(wsUrl: string): string | null {
  let u: URL;
  try {
    u = new URL(wsUrl);
  } catch {
    return null;
  }
  if (u.protocol !== "ws:" && u.protocol !== "wss:") return null;
  const path = u.pathname.replace(/\/[^/]*$/, "/health");
  return `${u.protocol === "wss:" ? "https" : "http"}://${u.host}${path}`;
}

const isRec = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

export function parseServerInfo(body: unknown): ServerInfo {
  if (!isRec(body) || !Array.isArray(body.reasons)) return UNKNOWN_SERVER;
  const live = isRec(body.demo_agent) && typeof body.demo_agent.live === "boolean" ? body.demo_agent.live : null;
  const auth = isRec(body.identity) ? "identity" : body.reasons.includes("no_credentials") ? "none" : "token";
  return { auth, live };
}

export async function fetchServerInfo(wsUrl: string, fetcher: (url: string) => Promise<{ json(): Promise<unknown> }>): Promise<ServerInfo> {
  const url = healthUrl(wsUrl);
  if (!url) return UNKNOWN_SERVER;
  try {
    return parseServerInfo(await (await fetcher(url)).json());
  } catch {
    return UNKNOWN_SERVER;
  }
}

/** The line under the sign-in field: where a token comes from, or why signing in cannot work on this server. */
export function signInHelp(auth: ServerAuth): string {
  switch (auth) {
    case "none":
      return "Approvals are switched off on this server: it has no credentials. Set SENTINEL_WS_TOKEN (one shared token) or SENTINEL_IDENTITY_FILE (one token per person) and restart it.";
    case "token":
      return "This server uses one shared token instead of personal sign-ins. Start or build this page with VITE_SENTINEL_WS_TOKEN set to the server's SENTINEL_WS_TOKEN.";
    default:
      return "Your administrator gives you this token. Administrators create one in the server/ folder with: python -m identity_cli add-operator <name> --tenant <team> --role approver --file identity.json";
  }
}
