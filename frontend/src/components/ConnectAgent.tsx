// ConnectAgent.tsx — "Connect an agent": three steps with copyable snippets, below the pending calls (it never moves them).

import { useRef, useState } from "react";
import { mcpClientConfig, proxyConfig, suggestAgentName, tokenVariable } from "../lib/connectAgent";
import type { ServerAuth } from "../lib/serverInfo";

function Snippet({ name, text }: { name: string; text: string }) {
  const pre = useRef<HTMLPreElement | null>(null);
  const [state, setState] = useState<"idle" | "copied" | "selected">("idle");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text); // not there on plain http (except localhost): select the text instead
      setState("copied");
    } catch {
      if (pre.current) window.getSelection()?.selectAllChildren(pre.current);
      setState("selected");
    }
  };
  return (
    <div className="guide-snippet">
      <pre ref={pre} data-testid={`snippet-${name}`}>{text}</pre>
      <button type="button" className="guide-secondary" data-testid={`copy-${name}`} onClick={() => void copy()}>
        {state === "copied" ? "Copied" : state === "selected" ? "Selected: press Ctrl+C / ⌘C" : `Copy ${name}`}
      </button>
    </div>
  );
}

export function ConnectAgent({ inboxUrl, serverAuth, first }: { inboxUrl: string; serverAuth: ServerAuth; first: boolean }) {
  const [agentName] = useState(() => suggestAgentName());
  return (
    <details className="inbox-section connect-agent" data-testid="connect-agent" data-tour="connect" open={first}>
      <summary className="inbox-subtitle">{first ? "Connect your first agent" : "Connect another agent"}</summary>
      <p>
        SENTINEL sits between an agent (Claude Code, Claude Desktop, Cursor, …) and its tools. You need the AirLock folder on the agent’s
        computer, with Python (<code>pip install -r requirements-proxy.txt</code> done once) and Node.js for the example below. Each agent needs its own <code>session_id</code>.
      </p>
      <ol>
        <li>
          Save this as <code>proxy.json</code>. Replace <code>/path/to/a/folder</code> with the folder the agent may work in:
          <Snippet name="proxy.json" text={proxyConfig(inboxUrl, agentName)} />
        </li>
        <li>
          Give the agent this MCP server instead of its own, with your real paths and token. {tokenVariable(serverAuth).help}
          <Snippet name="MCP config" text={mcpClientConfig(serverAuth)} />
        </li>
        <li>Ask the agent to list or read a file. The call appears under “Pending approval” above, and waits for you.</li>
      </ol>
    </details>
  );
}
