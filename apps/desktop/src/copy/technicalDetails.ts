import type { TechnicalDetails } from "../lib/types";

export function formatTechnicalDetails(detail: TechnicalDetails | null): string {
  if (detail === null) return "";
  return [
    detail.message,
    detail.http_status == null ? "" : `HTTP ${detail.http_status}`,
    detail.exit_code == null ? "" : `退出码 ${detail.exit_code}`,
    detail.stdout ? `stdout\n${detail.stdout}` : "",
    detail.stderr ? `stderr\n${detail.stderr}` : "",
  ].filter(Boolean).join("\n");
}
