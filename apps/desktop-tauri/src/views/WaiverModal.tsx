import type { Finding } from "../ipc";

interface Props {
  waiverTarget: Finding;
  waiverOwner: string;
  waiverExpires: string;
  waiverReason: string;
  waiverScopeLocation: boolean;
  waiverError: string | null;
  busy: boolean;
  onChangeOwner: (value: string) => void;
  onChangeExpires: (value: string) => void;
  onChangeReason: (value: string) => void;
  onChangeScopeLocation: (value: boolean) => void;
  onClose: () => void;
  onSubmit: () => void;
}

export default function WaiverModal({
  waiverTarget,
  waiverOwner,
  waiverExpires,
  waiverReason,
  waiverScopeLocation,
  waiverError,
  busy,
  onChangeOwner,
  onChangeExpires,
  onChangeReason,
  onChangeScopeLocation,
  onClose,
  onSubmit,
}: Props) {
  return (
<div className="fixed inset-0 flex items-center justify-center bg-black/70 p-6">
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="waiver-modal-title"
            className="w-full max-w-lg rounded-2xl border border-shield-line bg-shield-panel p-6"
          >
            <h2 id="waiver-modal-title" className="text-lg font-bold">
              Waive Finding (No Fix) — {waiverTarget.rule_id}
            </h2>
            <p className="mt-1 text-sm text-shield-muted">{waiverTarget.title}</p>
            <p className="mt-2 rounded-lg border border-shield-line bg-shield-bg p-2.5 text-xs text-shield-text">
              <strong>This does not fix the issue.</strong> It records an expiring{" "}
              <span className="font-mono">[[waiver]]</span> exception in{" "}
              <span className="font-mono">.sec-kit.toml</span> inside an undoable rollback snapshot so
              auditors can see who accepted the risk, why, and when it expires. Expired waivers
              automatically re-activate and raise <span className="font-mono">POLICY-001</span>.
            </p>

            <div className="mt-4 space-y-3 text-xs">
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block">
                  <span className="text-shield-muted">Owner</span>
                  <input
                    type="text"
                    value={waiverOwner}
                    placeholder="e.g. platform-sec"
                    onChange={(event) => onChangeOwner(event.target.value)}
                    className="mt-1 w-full rounded-lg border border-shield-line bg-shield-bg px-2.5 py-1.5 text-xs text-shield-text"
                  />
                </label>
                <label className="block">
                  <span className="text-shield-muted">Expires on (YYYY-MM-DD)</span>
                  <input
                    type="date"
                    value={waiverExpires}
                    onChange={(event) => onChangeExpires(event.target.value)}
                    className="mt-1 w-full rounded-lg border border-shield-line bg-shield-bg px-2.5 py-1.5 font-mono text-xs text-shield-text"
                  />
                </label>
              </div>

              {waiverTarget.location !== null && waiverTarget.location !== "" && (
                <label className="flex items-center gap-2 text-shield-text">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5 accent-blue-600"
                    checked={waiverScopeLocation}
                    onChange={(event) => onChangeScopeLocation(event.target.checked)}
                  />
                  <span>
                    Limit waiver to{" "}
                    <span className="font-mono">
                      {waiverTarget.location.replace(/:\d+$/, "")}
                    </span>
                  </span>
                </label>
              )}

              <label className="block">
                <span className="text-shield-muted">Justification / compensating control</span>
                <textarea
                  rows={3}
                  value={waiverReason}
                  placeholder="Why is this risk accepted and what compensating control mitigates it?"
                  onChange={(event) => onChangeReason(event.target.value)}
                  className="mt-1 w-full rounded-lg border border-shield-line bg-shield-bg px-2.5 py-1.5 text-xs text-shield-text"
                />
              </label>
            </div>

            {waiverError !== null && (
              <p className="mt-3 rounded-lg border border-shield-bad bg-red-950/40 p-2.5 text-xs text-red-200">
                {waiverError}
              </p>
            )}

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                className="btn-quiet text-xs"
                onClick={() => onClose()}
                disabled={busy}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-primary text-xs"
                onClick={() => onSubmit()}
                disabled={busy}
              >
                {busy ? "Recording…" : "Record Expiring Waiver"}
              </button>
            </div>
          </div>
        </div>
  );
}
