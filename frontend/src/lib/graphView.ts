// graphView.ts — what the kill-chain graph shows: the step that needs attention at full size, else everything.

export interface GraphView {
  padding: number;
  nodes?: { id: string }[];
  minZoom?: number;
  maxZoom?: number;
}

export function viewFor(focusId: string | null): GraphView {
  return focusId === null ? { padding: 0.2, maxZoom: 1 } : { padding: 0.2, nodes: [{ id: focusId }], minZoom: 0.8, maxZoom: 1 };
}
