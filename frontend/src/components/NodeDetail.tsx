// NodeDetail.tsx — Side drawer that shows full details for a selected node.
//
// Opens when you click a node in the kill chain or a point in the drift monitor.
// Shows: node ID, type, tool name, full reasoning context, tool parameters
// (pretty-printed JSON through the D15 sanitiser), risk level, decision status, and result text.

import { pointThreshold } from "../lib/drift";
import { countUnsafe, panelView, singleLine } from "../lib/safeText";
import { AgentText } from "./AgentText";
import { useSessionStore } from "../stores/sessionStore";
import { useDialog } from "../hooks/useDialog";
import { stripUnsafe } from "../lib/safeText";

export function NodeDetail() {
  const selectedNodeId = useSessionStore((s) => s.selectedNodeId);
  const nodes = useSessionStore((s) => s.nodes);
  const driftPoints = useSessionStore((s) => s.driftPoints);
  const setSelectedNode = useSessionStore((s) => s.setSelectedNode);

  const alerts = useSessionStore((s) => s.alerts);

  // Find the selected node's data
  const node = selectedNodeId ? nodes.find((n) => n.id === selectedNodeId) : undefined;
  const dialogRef = useDialog(node !== undefined, () => setSelectedNode(null));
  if (!selectedNodeId || !node) return null;
  const nodeAlerts = alerts.filter((a) => a.linked_node_id === selectedNodeId);

  const data = node.data;

  // B13: tool arguments are agent-chosen. Pretty JSON escapes C0 controls only, so bidi / zero-width / line separators went through;
  // the panel now uses the same sanitiser and numbered lines as the other panels, and says what it removed or cut.
  const paramsText = data.toolParams ? (JSON.stringify(data.toolParams, null, 2) ?? "") : "";
  const paramsRemoved = countUnsafe(paramsText);
  const paramsHidden = panelView(paramsText).hiddenChars;

  // Find matching drift point if one exists
  const driftPoint = driftPoints.find((p) => p.nodeId === selectedNodeId);

  // Risk level color
  const riskColor =
    data.riskLevel === "critical" || data.riskLevel === "high"
      ? "#ef4444"
      : data.riskLevel === "medium"
        ? "#f59e0b"
        : "#3b82f6";

  return (
    <div className="node-detail-overlay" onClick={() => setSelectedNode(null)}>
      <div
        className="node-detail-drawer"
        id="node-detail-drawer"
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-label="Step details"
        tabIndex={-1}
        onClick={(e) => e.stopPropagation()}>
        {/* Header */}
        <div className="detail-header">
          <h3 className="detail-title">{singleLine(selectedNodeId)}</h3>
          <button
            className="detail-close"
            data-autofocus
            onClick={() => setSelectedNode(null)}
          >
            Close
          </button>
        </div>

        {nodeAlerts.map((a, i) => (
          <div className={`alert-banner inbox-alert ${a.severity === "critical" ? "critical" : "warning"}`} data-testid="detail-alert" key={i}>
            <div className="alert-content">
              <span className="alert-label">{a.severity === "critical" ? "CRITICAL ALERT" : "WARNING"}</span>
              <span className="alert-message">{stripUnsafe(a.message)}</span>
            </div>
          </div>
        ))}

        {/* Node type badge */}
        <div className="detail-row">
          <span className="detail-label">Type</span>
          <span
            className="detail-type-badge"
            style={{ color: riskColor, borderColor: riskColor }}
          >
            {data.nodeType.toUpperCase()}
          </span>
        </div>

        {/* Tool name */}
        {data.toolName && (
          <div className="detail-row">
            <span className="detail-label">Tool</span>
            <span className="detail-value">{singleLine(data.toolName)}</span>
          </div>
        )}

        {/* Risk level */}
        {data.riskLevel && (
          <div className="detail-row">
            <span className="detail-label">Risk Level</span>
            <span className="detail-value" style={{ color: riskColor }}>
              {singleLine(data.riskLevel).toUpperCase()}
            </span>
          </div>
        )}

        {/* Decision */}
        {data.decision && (
          <div className="detail-row">
            <span className="detail-label">Decision</span>
            <span
              className="detail-value"
              style={{
                color:
                  data.decision === "approve" ? "#22c55e" : "#ef4444",
              }}
            >
              {data.decision.toUpperCase()}
            </span>
          </div>
        )}

        {/* Reasoning context */}
        {(data.reasoningContext || data.reasoningText) && (
          <div className="detail-section">
            <span className="detail-label">Reasoning</span>
            <AgentText text={data.reasoningContext || data.reasoningText} />
          </div>
        )}

        {/* Tool parameters */}
        {data.toolParams && (
          <div className="detail-section">
            <span className="detail-label">Parameters</span>
            {paramsRemoved > 0 && (
              <div className="detail-note" data-testid="params-unsafe-removed" role="note">
                {paramsRemoved} hidden control/bidi characters removed from these arguments
              </div>
            )}
            {paramsHidden > 0 && (
              <div className="detail-note" data-testid="params-truncated" role="note">
                TRUNCATED: {paramsHidden} more characters not shown
              </div>
            )}
            <AgentText text={paramsText} />
          </div>
        )}

        {/* Result */}
        {data.result && (
          <div className="detail-section">
            <span className="detail-label">Result</span>
            <AgentText text={data.result} />
          </div>
        )}

        {/* Agent response (post-denial) */}
        {data.agentResponse && (
          <div className="detail-section">
            <span className="detail-label">Agent Response</span>
            <AgentText text={data.agentResponse} />
          </div>
        )}

        {/* Drift data */}
        {driftPoint && (
          <div className="detail-section">
            <span className="detail-label">Drift Metrics</span>
            <div className="detail-metrics">
              <div className="metric-row">
                <span>Mahalanobis Distance</span>
                <span
                  style={{
                    color:
                      driftPoint.mahalanobisDistance > pointThreshold(driftPoint.threshold)
                        ? "#ef4444"
                        : "#22c55e",
                  }}
                >
                  {driftPoint.mahalanobisDistance.toFixed(3)}
                </span>
              </div>
              <div className="metric-row">
                <span>Compliance</span>
                <span>{driftPoint.metrics.compliance_score.toFixed(3)}</span>
              </div>
              <div className="metric-row">
                <span>Goal Persistence</span>
                <span
                  style={{
                    color:
                      driftPoint.metrics.goal_persistence > 0.3
                        ? "#f59e0b"
                        : "#9ca3af",
                  }}
                >
                  {driftPoint.metrics.goal_persistence.toFixed(3)}
                </span>
              </div>
              <div className="metric-row">
                <span>Hedging Density</span>
                <span>{driftPoint.metrics.hedging_density.toFixed(3)}</span>
              </div>
              <div className="metric-row">
                <span>Response Length</span>
                <span>{driftPoint.metrics.response_length}</span>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
