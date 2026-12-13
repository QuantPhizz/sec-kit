import { useState } from "react";
import type { OsGuide as Guide } from "../ipc";

/**
 * Three-step, OS-specific guidance rendered next to a finding.
 *
 * Copy-only: the optional command is shown for the operator to copy and is never
 * executed by the app. The backend omits commands entirely on the family
 * profile, so this component simply renders whatever it is given.
 */
export default function OsGuideSteps({ guide }: { guide: Guide }) {
  const [open, setOpen] = useState(false);

  return (
    <div className="mt-2">
      <button
        type="button"
        className="btn-quiet text-xs"
        aria-expanded={open}
        onClick={() => setOpen((current) => !current)}
      >
        {open ? "Hide steps" : `Show ${guide.steps.length} steps`}
      </button>
      {open && (
        <ol className="mt-2 space-y-1.5 text-xs">
          {guide.steps.map((step, index) => (
            <li key={`${guide.rule_id}-${index}`} className="rounded border border-shield-line p-2">
              <span className="font-semibold text-shield-text">
                {index + 1}. {step.title}
              </span>
              <p className="mt-0.5 text-shield-muted">{step.detail}</p>
              {step.command !== null && step.command !== undefined && (
                <code className="mt-1 block break-all rounded bg-shield-bg px-1.5 py-1 font-mono">
                  {step.command}
                </code>
              )}
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
