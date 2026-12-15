import type { ReactNode } from "react";
import { Button } from "../ui";

export function LedgerGroupHeader({ name, detail, retryLabel, onRetry }: {
  name: string;
  detail?: ReactNode;
  retryLabel?: string | undefined;
  onRetry?: () => void;
}) {
  return (
    <header className="ledger-group-head">
      <h2>{name}</h2>
      {detail}
      {retryLabel && onRetry ? <Button variant="ghost" size="sm" onClick={onRetry}>{retryLabel}</Button> : null}
    </header>
  );
}
