import { expect, test } from "bun:test";
import { AUDIT_EVENT_TYPES } from "../../src/evidence/audit-chain.ts";
import { auditEventLabel } from "../../web/src/lib/audit-event-label.ts";

test("every audit event type has its own Japanese name", () => {
  const labels = AUDIT_EVENT_TYPES.map(auditEventLabel);
  for (const l of labels) expect(l).toMatch(/[ぁ-んァ-ヶ一-龠]/);
  expect(new Set(labels).size).toBe(AUDIT_EVENT_TYPES.length);
});

test("a type that is no longer known has no name", () => {
  expect(auditEventLabel("KEY_ROTATED")).toBeNull();
  expect(auditEventLabel("toString")).toBeNull();
});
