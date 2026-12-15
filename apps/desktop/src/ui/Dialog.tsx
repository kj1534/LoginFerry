import type { MouseEvent, ReactNode } from "react";
import { useEffect, useId, useRef } from "react";
import { X } from "lucide-react";
import { Button } from "./Button";

export type DialogWidth = "sm" | "md" | "lg";

export type DialogProps = {
  title: string;
  children: ReactNode;
  /** 底部按钮区，通常放「取消」与主操作。 */
  footer?: ReactNode;
  /** 底部左侧的说明文字，例如唯一免责说明。 */
  footnote?: ReactNode;
  width?: DialogWidth;
  /** 默认 `true`；`false` 时拦截 Esc 与遮罩点击（例如写盘进行中）。 */
  canClose?: boolean;
  onClose: () => void;
  className?: string;
};

/**
 * 原生 `<dialog>` 弹窗：`showModal()` 打开、关闭后焦点归还触发源，
 * 内容区滚动与 `overscroll-behavior: contain` 由 `overlays.css` 承担。
 */
export function Dialog({
  title,
  children,
  footer,
  footnote,
  width = "md",
  canClose = true,
  onClose,
  className,
}: DialogProps) {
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
      className={["modal-dialog", `modal-dialog--${width}`, className]
        .filter(Boolean)
        .join(" ")}
      aria-modal="true" aria-labelledby={titleId}
      onClick={event => event.stopPropagation()}
      onCancel={(event) => {
        event.preventDefault();
        if (canClose) onClose();
      }}
      onMouseDown={handleBackdrop}
    >
      <div className="dialog-head">
        <h2 id={titleId} className="truncate" style={{ flex: "1 1 auto" }}>
          {title}
        </h2>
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
