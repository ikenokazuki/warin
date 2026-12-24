import { auditEventLabel } from "../lib/audit-event-label.ts";

/** Japanese name with the recorded code under it, so a row can be matched to the evidence package. */
export function AuditEventName({ type }: { type: string }) {
  const label = auditEventLabel(type);
  if (!label) return <span className="mono">{type}</span>;
  return (
    <>
      <strong>{label}</strong>
      <br />
      <span className="mono">{type}</span>
    </>
  );
}
