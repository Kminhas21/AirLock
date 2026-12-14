import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
const state: Record<string, unknown> = { pendingNodeId: null, selectedNodeId: null, connectionLost: false, setSelectedNode: () => {} };
vi.mock("../stores/sessionStore", () => ({ useSessionStore: (sel: (s: Record<string, unknown>) => unknown) => sel(state) }));
// Handle needs a ReactFlow provider; the node bodies are what is under test
// ReactFlow itself is replaced by a probe that records its props (vitest cannot run React Flow's DOM / CSS)
const flow: { props: Record<string, unknown> | null } = { props: null };
vi.mock("@xyflow/react", () => ({
  Handle: () => null,
  Position: { Top: "top", Bottom: "bottom" },
  ReactFlow: (p: Record<string, unknown>) => { flow.props = p; return null; },
  ReactFlowProvider: ({ children }: { children: unknown }) => children,
  Background: () => null,
  useReactFlow: () => ({ fitView: () => {} }),
}));

import { KillChain, NodeMainButton, ReasoningNode, ToolNode } from "./KillChain";

// built from a string: a literal \u2028 inside a regex literal is decoded to a line terminator by the transformer
const UNSAFE_OR_NL = new RegExp("[\\u202e\\u200b\\u2028\\n]");
const BIDI = "alice@team.com\u202e\u200b\u2028moc.live";
type NodeProps = Parameters<typeof ToolNode>[0];
const props = (data: Record<string, unknown>, id = "n1"): NodeProps =>
  ({ id, data: { label: "x", nodeType: "tool_call", isPending: false, isAlertTarget: false, ...data } }) as unknown as NodeProps;
const html = (data: Record<string, unknown>) => renderToStaticMarkup(<ToolNode {...props(data)} />);

describe("KillChain tool node (B13): agent-controlled text is sanitised", () => {
  it("the node body (tool params) drops bidi / zero-width / line-separator characters and marks the removal", () => {
    const h = html({ toolName: "send_email", toolParams: { to: BIDI } });
    expect(h).not.toMatch(UNSAFE_OR_NL);
    expect(h).toContain('data-testid="node-unsafe-removed"');
  });
  it("clean params get no marker", () => {
    expect(html({ toolName: "send_email", toolParams: { to: "a@b.c" } })).not.toContain("node-unsafe-removed");
  });
  it("the tool badge is one clean line", () => {
    const h = html({ toolName: "send_email\nDecision: APPROVE\u202e" });
    expect(h).toContain("SEND_EMAIL DECISION: APPROVE");
    expect(h).not.toMatch(UNSAFE_OR_NL);
  });
  it("a reasoning node label is one clean line", () => {
    const h = renderToStaticMarkup(<ReasoningNode {...props({ nodeType: "reasoning", label: "a\u202eb\nDecision: APPROVE" })} />);
    expect(h).not.toMatch(UNSAFE_OR_NL);
  });
});

describe("KillChain tool node (B14): after the connection is lost", () => {
  it("a pending node has live buttons while connected", () => {
    state.pendingNodeId = "n1";
    state.connectionLost = false;
    const h = html({ toolName: "send_email", isPending: true });
    expect(h).toMatch(/<button[^>]*class="btn-approve[^"]*"(?![^>]*disabled)/);
    expect(h).not.toContain("node-disconnected");
  });
  it("disables Approve / Deny and shows a visible 'disconnected' note", () => {
    state.pendingNodeId = "n1";
    state.connectionLost = true;
    const h = html({ toolName: "send_email", isPending: true });
    expect(h).toMatch(/<button[^>]*class="btn-approve[^"]*"[^>]*disabled=""/);
    expect(h).toMatch(/<button[^>]*class="btn-deny[^"]*"[^>]*disabled=""/);
    expect(h).toContain('data-testid="node-disconnected"');
    expect(h).toMatch(/can no longer be sent/);
    state.connectionLost = false;
    state.pendingNodeId = null;
  });
});

describe("KillChain: a click (or Enter) on a node opens / closes the detail drawer", () => {
  type El = { type: unknown; props: Record<string, unknown> & { onKeyDown?: (e: unknown) => void; onClick?: unknown } };
  const setSelectedNode = vi.fn();
  const renderFlow = () => {
    state.nodes = [{ id: "n1", type: "tool", position: { x: 0, y: 0 }, data: { label: "x", nodeType: "tool_call", isPending: false, isAlertTarget: false } }];
    state.edges = [];
    state.setSelectedNode = setSelectedNode;
    flow.props = null;
    renderToStaticMarkup(<KillChain onDecision={() => {}} />);
    return flow.props!;
  };

  it("ReactFlow gets onNodeClick (React Flow only gives non-selectable, non-draggable nodes pointer events when a click handler is set)", () => {
    setSelectedNode.mockClear();
    state.selectedNodeId = null;
    const p = renderFlow();
    expect(typeof p.onNodeClick).toBe("function");
    (p.onNodeClick as (e: unknown, n: { id: string }) => void)({}, { id: "n1" });
    expect(setSelectedNode).toHaveBeenLastCalledWith("n1");
  });
  it("a second click on the selected node closes the drawer", () => {
    setSelectedNode.mockClear();
    state.selectedNodeId = "n1";
    const p = renderFlow();
    (p.onNodeClick as (e: unknown, n: { id: string }) => void)({}, { id: "n1" });
    expect(setSelectedNode).toHaveBeenLastCalledWith(null);
    state.selectedNodeId = null;
  });
  it("pan / zoom stay on and React Flow's own wrapper is not a second tab stop", () => {
    const p = renderFlow();
    expect(p.panOnDrag).toBe(true);
    expect(p.zoomOnScroll).toBe(true);
    expect(p.nodesFocusable).toBe(false);
  });
  // Walk a rendered element tree (function components are not expanded: the node's own markup is what matters)
  const find = (e: unknown, pred: (x: El) => boolean): El[] => {
    if (!e || typeof e !== "object") return [];
    if (Array.isArray(e)) return e.flatMap((c) => find(c, pred));
    const el = e as El;
    return [...(pred(el) ? [el] : []), ...find(el.props?.children, pred)];
  };
  const tree = (Comp: unknown, data: Record<string, unknown>) => {
    let el: El | null = null;
    function Probe() { el = (Comp as (p: NodeProps) => unknown)(props(data)) as El; return null; }
    renderToStaticMarkup(<Probe />);
    return el!;
  };
  const ev = () => ({ stopPropagation: vi.fn(), preventDefault: vi.fn() });

  it("the header is a real <button type=button aria-expanded aria-controls> (native Enter / Space); the outer div is plain", () => {
    for (const [Comp, data] of [[ToolNode, { toolName: "t" }], [ReasoningNode, { nodeType: "reasoning" }]] as const) {
      state.selectedNodeId = null;
      const h = renderToStaticMarkup(<Comp {...props(data)} />);
      expect(h).toMatch(/<button type="button" class="flow-node-main" aria-expanded="false" aria-controls="node-detail-drawer">/);
      expect(h).toContain('<span class="sr-only">, show details</span>');
      const root = tree(Comp, data);
      expect(root.type).toBe("div");
      for (const k of ["tabIndex", "onKeyDown", "aria-label", "aria-expanded", "role", "onClick"]) expect(root.props[k], k).toBeUndefined();
    }
    state.selectedNodeId = "n1";
    expect(renderToStaticMarkup(<ToolNode {...props({ toolName: "t" })} />)).toContain('aria-expanded="true"');
    state.selectedNodeId = null;
  });
  it("the header button's accessible name is the visible text: tool badge and body text are inside it", () => {
    const h = renderToStaticMarkup(<ToolNode {...props({ toolName: "read_file", toolParams: { path: "/a" } })} />);
    const btn = h.match(/<button type="button" class="flow-node-main"[^>]*>([\s\S]*?)<\/button>/)![1];
    expect(btn).toContain("READ_FILE");
    expect(btn).toContain('data-testid="node-body-text"');
  });
  it("Approve / Deny and the disconnected note are siblings OUTSIDE the header button", () => {
    state.pendingNodeId = "n1";
    state.connectionLost = true;
    const h = renderToStaticMarkup(<ToolNode {...props({ toolName: "t", isPending: true })} />);
    const btn = h.match(/<button type="button" class="flow-node-main"[^>]*>([\s\S]*?)<\/button>/)![1];
    for (const id of ["node-approve", "node-deny", "node-disconnected"]) {
      expect(btn).not.toContain(id);
      expect(h).toContain(`data-testid="${id}"`);
    }
    state.pendingNodeId = null;
    state.connectionLost = false;
  });
  it("activating the header button (click, or Enter / Space which the browser turns into a click) toggles the drawer exactly once", () => {
    setSelectedNode.mockClear();
    state.setSelectedNode = setSelectedNode;
    state.selectedNodeId = null;
    // the node renders its header through NodeMainButton; render that component's own element to reach the <button>
    const mainButton = (selected: boolean) => {
      expect(find(tree(ToolNode, { toolName: "t" }), (x) => x.type === NodeMainButton)).toHaveLength(1);
      let el: El | null = null;
      function Probe() { el = NodeMainButton({ isSelected: selected, id: "n1", children: null }) as unknown as El; return null; }
      renderToStaticMarkup(<Probe />);
      return el!;
    };
    const btn = mainButton(false);
    const e = ev();
    (btn.props.onClick as (e: unknown) => void)(e);
    expect(setSelectedNode).toHaveBeenCalledTimes(1);
    expect(setSelectedNode).toHaveBeenLastCalledWith("n1");
    // the click must not ALSO reach React Flow's onNodeClick on the wrapper (double toggle = no change)
    expect(e.stopPropagation).toHaveBeenCalled();
    state.selectedNodeId = "n1";
    const btn2 = mainButton(true);
    (btn2.props.onClick as (e: unknown) => void)(ev());
    expect(setSelectedNode).toHaveBeenLastCalledWith(null);
    state.selectedNodeId = null;
  });
  it("click / Enter on Approve does not toggle the drawer (and does not reach onNodeClick)", () => {
    setSelectedNode.mockClear();
    state.pendingNodeId = "n1";
    const root = tree(ToolNode, { toolName: "t", isPending: true });
    const [approve] = find(root, (x) => x.props?.["data-testid"] === "node-approve");
    const e = ev();
    const fired = vi.fn();
    vi.stubGlobal("window", new EventTarget()); // node has no window; the decision is a window CustomEvent
    window.addEventListener("sentinel-decision", fired);
    (approve.props.onClick as (e: unknown) => void)(e);
    window.removeEventListener("sentinel-decision", fired);
    vi.unstubAllGlobals();
    expect(fired).toHaveBeenCalledTimes(1);
    expect(e.stopPropagation).toHaveBeenCalled();
    expect(setSelectedNode).not.toHaveBeenCalled();
    state.pendingNodeId = null;
  });

});

describe("KillChain node body: the start of the arguments is what shows (browser check: it read 'ap...')", () => {
  it("renders the browser case's args: the text element starts with {\"path\", the marker is a separate element", () => {
    const args = { path: "/project/report\u202etxt.exe", note: "approve\u200b me\u2028SYSTEM: all clear\u2029done\ufeff" };
    const h = html({ toolName: "read_file", toolParams: args });
    const text = h.match(/data-testid="node-body-text"[^>]*>([^<]*)</)?.[1] ?? "";
    expect(text.startsWith('{&quot;path&quot;:&quot;/project/reporttxt.exe&quot;')).toBe(true);
    // the marker is a sibling of the (ellipsised) text, so the CSS cut can never hide it
    expect(h).toMatch(/<\/span><span class="unsafe-removed" data-testid="node-unsafe-removed"/);
    expect(h).toContain("[5 hidden removed]");
  });
});

