// Guide.tsx — the first-visit welcome and the guided tour (lib/tour.ts). Both are panels in the page, not popups over it.

import { useEffect, useRef, type KeyboardEvent } from "react";
import type { TourStep } from "../lib/tour";

interface WelcomeProps {
  onTour: () => void;
  /** undefined: the demo cannot start right now (sign-in needed, not connected, a run is going). */
  onDemo?: () => void;
  onDismiss: () => void;
}

export function Welcome({ onTour, onDemo, onDismiss }: WelcomeProps) {
  return (
    <section className="guide-panel" data-testid="welcome" aria-label="Welcome">
      <div className="guide-text">
        <h2 className="guide-title">AI agents ask here before they act</h2>
        <p>SENTINEL holds what an agent wants to do, shows you exactly what it is, and runs it only when you say yes (or a rule you chose does).</p>
      </div>
      <div className="guide-buttons">
        <button type="button" className="guide-primary" data-testid="welcome-tour" onClick={onTour}>
          Show me around
        </button>
        {onDemo && (
          <button type="button" className="guide-secondary" data-testid="welcome-demo" onClick={onDemo}>
            Play the recorded demo
          </button>
        )}
        <button type="button" className="guide-secondary" data-testid="welcome-dismiss" onClick={onDismiss}>
          Not now
        </button>
      </div>
    </section>
  );
}

interface TourProps {
  steps: TourStep[];
  index: number;
  onStep: (index: number) => void;
  onClose: () => void;
}

export function Tour({ steps, index, onStep, onClose }: TourProps) {
  const step = steps[index];
  const last = index === steps.length - 1;
  const next = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    next.current?.focus(); // stays on Next while stepping; the live region reads each step
  }, []);
  useEffect(() => {
    document.querySelector(`[data-tour="${step.target}"]`)?.scrollIntoView({ block: "nearest" });
  }, [step.target, step.view]);

  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape") onClose();
  };
  return (
    <section className="guide-panel tour" data-testid="tour" aria-label="Guided tour" onKeyDown={onKey}>
      <div className="guide-text" aria-live="polite">
        <h2 className="guide-title" data-testid="tour-title">
          <span className="guide-count">
            {index + 1} of {steps.length}
          </span>{" "}
          {step.title}
        </h2>
        <p>{step.body}</p>
      </div>
      <div className="guide-buttons">
        <button type="button" className="guide-secondary" data-testid="tour-back" disabled={index === 0} onClick={() => onStep(index - 1)}>
          Back
        </button>
        <button type="button" ref={next} className="guide-primary" data-testid="tour-next" onClick={() => (last ? onClose() : onStep(index + 1))}>
          {last ? "Done" : "Next"}
        </button>
        <button type="button" className="guide-secondary" data-testid="tour-close" onClick={onClose} hidden={last}>
          End tour
        </button>
      </div>
    </section>
  );
}
