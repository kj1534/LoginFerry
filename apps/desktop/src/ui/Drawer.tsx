import type { MouseEvent, ReactNode } from "react";
import { useEffect, useId, useRef } from "react";
import { X } from "lucide-react";
import { Button } from "./Button";

export type DrawerProps = {
  title: string;
  /** 标题下方的副标题，例如「{设备名} · 连接地址 {端点}」。 */
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  footnote?: ReactNode;
  /** 默认 `true`；`false` 时拦截 Esc 与遮罩点击（例如确认写盘期间）。 */
  canClose?: boolean;
  onClose: () => void;
  className?: string;
};

/**
 * 右侧滑入抽屉：固定 460px（`overlays.css` `.drawer-dialog`），原生 `<dialog>`
 * 以 `showModal()` 打开，关闭后焦点归还触发源。
 */
export function Drawer({
  title,
  subtitle,
  children,
  footer,
  footnote,
  canClose = true,
  onClose,
  className,
}: DrawerProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const restoreRef = useRef<Element | null>(null);
  const titleId = useId();

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    restoreRef.current = document.activeElement;
    if (!dialog.open) {
      if (typeof dialog.showModal === "function") dialog.showModal();
      else dialog.setAttribute("open", "");
    }
    return () => {
      if (dialog.open) dialog.close();
      const previous = restoreRef.current;
      if (previous instanceof HTMLElement && previous.isConnected) previous.focus({ preventScroll: true });
      if (document.activeElement === document.body) document.getElementById("main-content")?.focus({ preventScroll: true });
    };
  }, []);

  const handleBackdrop = (event: MouseEvent<HTMLDialogElement>) => {
    if (!canClose) return;
    if (event.target === event.currentTarget) onClose();
  };

  return (
    <dialog
      ref={dialogRef}
      className={["drawer-dialog", className].filter(Boolean).join(" ")}
      aria-modal="true" aria-labelledby={titleId}
      onClick={event => event.stopPropagation()}
      onCancel={(event) => {
        event.preventDefault();
        if (canClose) onClose();
      }}
      onMouseDown={handleBackdrop}
    >
      <div className="dialog-head" style={{ alignItems: "flex-start", paddingBlock: "var(--sp-2)" }}>
        <div style={{ flex: "1 1 auto", minWidth: 0 }}>
          <h2 id={titleId} className="truncate">
            {title}
          </h2>
          {subtitle ? (
            <p
              className="truncate"
              style={{
                fontSize: "var(--fs-meta)",
                lineHeight: "var(--lh-meta)",
                color: "var(--ink-tertiary)",
              }}
            >
              {subtitle}
            </p>
          ) : null}
        </div>
        {canClose ? (
          <Button
            variant="ghost"
            size="sm"
            aria-label="关闭"
            onClick={onClose}
            icon={<X size={16} aria-hidden="true" />}
          />
        ) : null}
      </div>

      <div className="dialog-body">{children}</div>

      {footer ? (
        <div className="dialog-foot">
          {footnote ? <p className="dialog-footnote">{footnote}</p> : null}
          {footer}
        </div>
      ) : null}
    </dialog>
  );
}
