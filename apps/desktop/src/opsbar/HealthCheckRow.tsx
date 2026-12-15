import { checkNextStep, checkTitle, HEALTH_COPY, SKIPPED_TITLE } from "../copy/healthCopy";
import type { DoctorCheck } from "../lib/types";

const STATUS = {
  pass: { icon: "✓", label: "通过" },
  fail: { icon: "✕", label: "未通过" },
  skipped: { icon: "—", label: SKIPPED_TITLE },
};

export function HealthCheckRow({ check }: { check: DoctorCheck }) {
  const status = STATUS[check.status];
  return (
    <li className={`health-check-row health-check-row--${check.status}`}>
      <span className="health-check-icon" role="img" aria-label={status.label}>{status.icon}</span>
      <span>{check.status === "skipped" ? HEALTH_COPY[check.check].label : checkTitle(check)}</span>
      <span className="field-hint">{checkNextStep(check) ?? (check.status === "skipped" ? SKIPPED_TITLE : "")}</span>
    </li>
  );
}
