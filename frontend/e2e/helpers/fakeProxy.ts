import { API_PORT } from "./traces";

/** A minimal /proxy/ws client: many calls held AT ONCE by one session, which the one-call-at-a-time agent_cli cannot do. The hub is the real one. */
export async function fakeProxy(sessionId: string, token = process.env.INBOX_TOKEN ?? "") {
  const ws = new WebSocket(`ws://127.0.0.1:${API_PORT}/proxy/ws?token=${encodeURIComponent(token)}`);
  const decisions: Record<string, { decision: string; reason: string; note?: string }> = {};
  ws.onmessage = (m) => {
    const f = JSON.parse(String(m.data));
    if (f.event === "proxy_decision") decisions[f.call_id] = f;
  };
  await new Promise<void>((resolve, reject) => {
    ws.onopen = () => resolve();
    ws.onerror = () => reject(new Error("fake proxy could not connect"));
  });
  const send = (o: unknown) => ws.send(JSON.stringify(o));
  send({ event: "proxy_hello", session_id: sessionId, servers: ["fs"], auto_approve: [] });
  return {
    decisions,
    call: (callId: string, args: unknown = { path: `/tmp/${callId}` }, tool = "write_file") =>
      send({ event: "proxy_call", call_id: callId, server: "fs", tool, args, auto: false }),
    /** args as JSON text: a number JSON.stringify could not write */
    callRaw: (callId: string, args: string) => ws.send(`{"event":"proxy_call","call_id":"${callId}","server":"fs","tool":"pay","args":${args},"auto":false}`),
    cancel: (callId: string) => send({ event: "proxy_cancel", call_id: callId, reason: "client_cancelled" }),
    close: () => ws.close(),
  };
}
