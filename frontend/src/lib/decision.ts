// decision.ts — the Approve/Deny path from a kill-chain node to the socket.
// After an error, a failed ending or a lost connection the server-side gate is gone, so nothing is sent; a click the socket could not
// send is reported on screen instead of being dropped silently (B14).

import type { Decision, ClientMessage } from "../types/contracts";

export function submitDecision(
  ctx: { send: (m: ClientMessage) => boolean; connectionLost: boolean; setSessionError: (m: string) => void },
  nodeId: string,
  decision: Decision,
): void {
  if (ctx.connectionLost) return;
  if (!ctx.send({ event: "tool_decision", node_id: nodeId, decision })) {
    ctx.setSessionError("Not connected to the server: your decision was not sent.");
  }
}
