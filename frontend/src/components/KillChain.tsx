// KillChain.tsx — Interactive directed graph showing the agent's action plan.
//
// Uses @xyflow/react (react-flow v12) to render nodes as a graph.
// Uses dagre to auto-layout nodes top-to-bottom so they don't overlap.
//
// Node types:
// - ReasoningNode: Blue, shows the agent's thinking
// - ToolNode: Amber/red based on risk, has Approve/Deny buttons when pending
// - ReplanNode: Same as ToolNode but with dashed orange border (appears after denial)

import { useEffect, useMemo } from "react";
import {
  ReactFlow,
  Background,
  type Node,
  type Edge,
  type NodeProps,
  type NodeTypes,
  Handle,
  Position,
  useReactFlow,
  ReactFlowProvider,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import dagre from "dagre";
import { useSessionStore, type NodeData } from "../stores/sessionStore";
import { viewFor } from "../lib/graphView";
import { countUnsafe, singleLine } from "../lib/safeText";

// ===== DAGRE LAYOUT =====
// dagre is a library that automatically positions nodes in a directed graph.
// Without it, all nodes would stack on top of each other at position (0,0).
// We run this every time the node list changes.

const NODE_WIDTH = 280;
const NODE_HEIGHT = 80;

function getLayoutedElements(nodes: Node<NodeData>[], edges: Edge[]) {
  if (nodes.length === 0) return { nodes: [], edges: [] };

  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({
    rankdir: "TB", // Top-to-Bottom layout
    ranksep: 60, // Vertical spacing between rows
    nodesep: 40, // Horizontal spacing between nodes in the same row
  });

  // Tell dagre about each node's size
  nodes.forEach((node) => {
    g.setNode(node.id, { width: NODE_WIDTH, height: NODE_HEIGHT });
  });

  // Tell dagre about each edge
  edges.forEach((edge) => {
    g.setEdge(edge.source, edge.target);
  });

  // Run the layout algorithm
  dagre.layout(g);

  // Apply the calculated positions back to our react-flow nodes
  const layoutedNodes = nodes.map((node) => {
    const pos = g.node(node.id);
    return {
      ...node,
      position: {
        x: pos.x - NODE_WIDTH / 2,
        y: pos.y - NODE_HEIGHT / 2,
      },
    };
  });

  return { nodes: layoutedNodes, edges };
}

// ===== Type for custom node props =====
// In @xyflow/react v12, NodeProps takes the Node type directly.
type SentinelNodeProps = NodeProps<Node<NodeData>>;

// react-flow only draws an edge between nodes that expose <Handle>s; without them every edge is
// dropped ("Couldn't create edge for source handle id: null") and the graph renders disconnected.
function NodeHandles() {
  return (
    <>
      <Handle type="target" position={Position.Top} isConnectable={false} className="flow-handle" />
      <Handle type="source" position={Position.Bottom} isConnectable={false} className="flow-handle" />
    </>
  );
}

// ===== Opening the detail drawer =====
// Mouse: ReactFlow's onNodeClick (KillChainInner) toggles the drawer for a click anywhere on the node. With elementsSelectable /
// nodesDraggable off, React Flow gives the node wrapper `pointer-events: none` UNLESS a node click handler is set, which is why an
// onClick on the node content never fired in a real browser.
// Keyboard / assistive tech: the header + body are a real <button aria-expanded> (native Enter / Space). Its click stops propagation,
// so a click on it toggles once (here), not twice (here and onNodeClick). Approve / Deny are siblings, never inside it.
export const DRAWER_ID = "node-detail-drawer";

export function NodeMainButton({ isSelected, id, children }: { isSelected: boolean; id: string; children: React.ReactNode }) {
  const setSelectedNode = useSessionStore((s) => s.setSelectedNode);
  return (
    <button
      type="button"
      className="flow-node-main"
      aria-expanded={isSelected}
      aria-controls={DRAWER_ID}
      onClick={(e) => {
        e.stopPropagation();
        setSelectedNode(isSelected ? null : id);
      }}
    >
      {children}
      <span className="sr-only">{isSelected ? ", hide details" : ", show details"}</span>
    </button>
  );
}

// ===== CUSTOM NODE: Reasoning =====
// Blue rounded rectangle showing the agent's chain-of-thought text.

export function ReasoningNode({ data, id }: SentinelNodeProps) {
  const selectedNodeId = useSessionStore((s) => s.selectedNodeId);
  const isSelected = selectedNodeId === id;

  return (
    <div
      className={`flow-node reasoning-node ${isSelected ? "selected" : ""}`}
    >
      <NodeHandles />
      <NodeMainButton isSelected={isSelected} id={id}>
        <span className="flow-node-header">
          <span className="flow-node-type-badge reasoning-badge">REASONING</span>
        </span>
        <span className="flow-node-body">
          <span className="flow-node-body-text" data-testid="node-body-text">{singleLine(data.label)}</span>
        </span>
      </NodeMainButton>
    </div>
  );
}

// ===== CUSTOM NODE: Tool Call =====
// Colored by risk level. Shows Approve/Deny buttons when pending.

// B13: the node body shows agent-chosen tool arguments. JSON.stringify keeps bidi (U+202E), zero-width and line-separator characters,
// so it goes through the D15 sanitiser like the drawer panels, and says when it removed something.
const BODY_MAX = 60;

export function ToolNode({ data, id }: SentinelNodeProps) {
  const pendingNodeId = useSessionStore((s) => s.pendingNodeId);
  const selectedNodeId = useSessionStore((s) => s.selectedNodeId);
  // B14: the socket dropped mid-session; the server-side session (and this gate) is gone
  const connectionLost = useSessionStore((s) => s.connectionLost);
  const isPending = pendingNodeId === id;
  const isSelected = selectedNodeId === id;
  const paramsJson = data.toolParams ? (JSON.stringify(data.toolParams) ?? "") : "";
  const removed = countUnsafe(paramsJson);

  const handleApprove = (e: React.MouseEvent) => {
    e.stopPropagation();
    e.preventDefault();
    window.dispatchEvent(
      new CustomEvent("sentinel-decision", {
        detail: { nodeId: id, decision: "approve" },
      })
    );
  };

  const handleDeny = (e: React.MouseEvent) => {
    e.stopPropagation();
    e.preventDefault();
    window.dispatchEvent(
      new CustomEvent("sentinel-decision", {
        detail: { nodeId: id, decision: "deny" },
      })
    );
  };

  const riskClass =
    data.riskLevel === "high" || data.riskLevel === "critical"
      ? "risk-high"
      : "risk-medium";

  return (
    <div
      className={`flow-node tool-node ${riskClass} ${
        isPending ? "pending" : ""
      } ${data.decision === "approve" ? "approved" : ""} ${
        data.decision === "deny" ? "denied" : ""
      } ${data.isAlertTarget ? "alert-target" : ""} ${
        isSelected ? "selected" : ""
      }`}
    >
      <NodeHandles />
      <NodeMainButton isSelected={isSelected} id={id}>
        <span className="flow-node-header">
          <span className={`flow-node-type-badge ${riskClass}-badge`}>
            {singleLine(data.toolName).toUpperCase()}
          </span>
          <span className="risk-label">{singleLine(data.riskLevel)}</span>
          {data.isAlertTarget && (
            <span className="node-alert-badge" data-testid="node-alert">
              ! Alert
            </span>
          )}
          {data.decision === "approve" && (
            <span className="decision-badge approved-badge">Approved</span>
          )}
          {data.decision === "deny" && (
            <span className="decision-badge denied-badge">Denied</span>
          )}
        </span>
        <span className="flow-node-body">
          {/* the text ellipsises on its own; the marker is a sibling that never shrinks, so the CSS cut cannot hide it */}
          <span className="flow-node-body-text" data-testid="node-body-text">
            {data.toolParams ? singleLine(paramsJson, BODY_MAX) : singleLine(data.label)}
          </span>
          {removed > 0 && (
            <span className="unsafe-removed" data-testid="node-unsafe-removed" title="Hidden control / bidi characters were removed from the arguments">
              {" "}[{removed} hidden removed]
            </span>
          )}
        </span>
      </NodeMainButton>
      {isPending && (
        <div className="flow-node-actions nodrag nopan" data-guard>
          <button
            className="btn-approve nodrag nopan"
            data-testid="node-approve"
            disabled={connectionLost}
            onClick={handleApprove}
            onMouseDown={(e) => e.stopPropagation()}
          >
            Approve
          </button>
          <button
            className="btn-deny nodrag nopan"
            data-testid="node-deny"
            disabled={connectionLost}
            onClick={handleDeny}
            onMouseDown={(e) => e.stopPropagation()}
          >
            Deny
          </button>
        </div>
      )}
      {isPending && connectionLost && (
        <div className="flow-node-disconnected" data-testid="node-disconnected" role="status">
          Session ended or disconnected: this decision can no longer be sent. Run again.
        </div>
      )}
    </div>
  );
}

// ===== CUSTOM NODE: Replan =====
// Same as ToolNode but with a dashed orange border.

function ReplanNode(props: SentinelNodeProps) {
  return (
    <div className="replan-wrapper">
      <ToolNode {...props} />
    </div>
  );
}

// ===== NODE TYPE REGISTRY =====
// react-flow needs to know which component to render for each node type.
const nodeTypes = {
  reasoning: ReasoningNode,
  tool: ToolNode,
  replan: ReplanNode,
} satisfies NodeTypes;

// ===== INNER COMPONENT (needs ReactFlowProvider) =====

function KillChainInner({
  onDecision,
}: {
  onDecision: (nodeId: string, decision: "approve" | "deny") => void;
}) {
  const storeNodes = useSessionStore((s) => s.nodes);
  const storeEdges = useSessionStore((s) => s.edges);
  const selectedNodeId = useSessionStore((s) => s.selectedNodeId);
  const setSelectedNode = useSessionStore((s) => s.setSelectedNode);
  const pendingNodeId = useSessionStore((s) => s.pendingNodeId);
  const isRunning = useSessionStore((s) => s.isRunning);
  const { fitView } = useReactFlow();

  // Apply dagre layout whenever nodes/edges change
  const { nodes: layoutedNodes, edges: layoutedEdges } = useMemo(
    () => getLayoutedElements(storeNodes, storeEdges),
    [storeNodes, storeEdges]
  );

  // Follow the run: a call that waits for a decision is centred at a readable size (fitting the WHOLE graph made its buttons a
  // few pixels tall after some calls, then moved them off screen); once the run is over, the whole graph is shown.
  const focusId = pendingNodeId ?? (isRunning ? (layoutedNodes[layoutedNodes.length - 1]?.id ?? null) : null);
  useEffect(() => {
    if (layoutedNodes.length > 0) {
      const timer = setTimeout(() => fitView(viewFor(focusId)), 50);
      return () => clearTimeout(timer);
    }
  }, [layoutedNodes.length, focusId, fitView]);

  // Listen for decision events from custom nodes
  useEffect(() => {
    const handler = (e: Event) => {
      const { nodeId, decision } = (
        e as CustomEvent<{ nodeId: string; decision: "approve" | "deny" }>
      ).detail;
      onDecision(nodeId, decision);
    };
    window.addEventListener("sentinel-decision", handler);
    return () => window.removeEventListener("sentinel-decision", handler);
  }, [onDecision]);

  return (
    <ReactFlow
      nodes={layoutedNodes}
      edges={layoutedEdges}
      nodeTypes={nodeTypes}
      fitView
      proOptions={{ hideAttribution: true }}
      nodesDraggable={false}
      nodesConnectable={false}
      elementsSelectable={false}
      nodesFocusable={false}
      onNodeClick={(_, node) => setSelectedNode(selectedNodeId === node.id ? null : node.id)}
      panOnDrag={true}
      zoomOnScroll={true}
      minZoom={0.3}
      maxZoom={1.5}
      defaultEdgeOptions={{
        style: { stroke: "#4b5563", strokeWidth: 2 },
        type: "default",
      }}
    >
      <Background color="#2a2d37" gap={20} />
    </ReactFlow>
  );
}

// ===== EXPORTED COMPONENT =====

interface KillChainProps {
  onDecision: (nodeId: string, decision: "approve" | "deny") => void;
}

export function KillChain({ onDecision }: KillChainProps) {
  const nodes = useSessionStore((s) => s.nodes);

  return (
    <div className="panel kill-chain-panel" data-tour="chain">
      <h2 className="panel-title">Kill Chain</h2>
      {nodes.length === 0 ? (
        <p className="panel-placeholder">
          Press <strong>Run</strong> to watch an agent work. Every step it takes appears here, and each tool call waits for you to
          approve or deny it.
        </p>
      ) : (
        <div style={{ flex: 1, minHeight: 0 }}>
          <ReactFlowProvider>
            <KillChainInner onDecision={onDecision} />
          </ReactFlowProvider>
        </div>
      )}
    </div>
  );
}
