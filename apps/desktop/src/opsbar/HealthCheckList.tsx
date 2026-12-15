import type { DoctorCheck } from "../lib/types";
import { HealthCheckRow } from "./HealthCheckRow";

export function HealthCheckList({ name, checks }: { name: string; checks: DoctorCheck[] }) {
  const counts = { pass: 0, fail: 0, skipped: 0 };
  for (const check of checks) counts[check.status] += 1;
  return (
    <section className="issue-group">
      <header className="issue-group-head">
        <h4>{name}</h4>
        <span className="tag tag--ok">通过 {counts.pass}</span>
        <span className={counts.fail > 0 ? "tag tag--warn" : "tag"}>未通过 {counts.fail}</span>
        <span className="tag">未检查 {counts.skipped}</span>
      </header>
      <ul>{checks.map((check) => <HealthCheckRow key={check.check} check={check} />)}</ul>
    </section>
  );
}
