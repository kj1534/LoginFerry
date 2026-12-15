import type { ButtonHTMLAttributes, MouseEvent, ReactNode } from "react";
import { useId } from "react";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
export type ButtonSize = "md" | "sm";

export type ButtonProps = Omit<ButtonHTMLAttributes<HTMLButtonElement>, "disabled"> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** 纯提交/表单控件用；需要保留 Tab 焦点时改用 `disabledReason`。 */
  disabled?: boolean;
  /** 无障碍禁用：`aria-disabled` + `aria-describedby`，仍可 Tab 聚焦。 */
  disabledReason?: string;
  description?: string;
  icon?: ReactNode;
  children?: ReactNode;
};

/**
 * `exactOptionalPropertyTypes` 下不能显式传 `undefined`，
 * 这里把「没有禁用原因」折成空属性，供按钮与菜单项展开。
 */
export function reasonProps(reason: string | null | undefined): { disabledReason?: string } {
  const text = reason ?? null;
  return text === null ? {} : { disabledReason: text };
}

/**
 * 统一按钮：`variant` / `size` 对应 `controls.css` 的 `.btn--*` 修饰类。
 * 传 `disabledReason` 时不会挂原生 `disabled`，避免键盘用户找不到被禁用的控件。
 */
export function Button({
  variant = "secondary",
  size = "md",
  disabled = false,
  disabledReason,
  description,
  icon,
  children,
  className,
  type = "button",
  title,
  onClick,
  ...rest
}: ButtonProps) {
  const reasonId = useId();
  const showTip = className?.split(" ").includes("has-tip") && Boolean(description);
  const ariaBlocked = !disabled && Boolean(disabledReason);
  const help = disabledReason ?? description;
  const describedBy = [rest["aria-describedby"], help ? reasonId : null].filter(Boolean).join(" ");

  const classes = ["btn", `btn--${variant}`, `btn--${size}`, className]
    .filter(Boolean)
    .join(" ");

  const handleClick = (event: MouseEvent<HTMLButtonElement>) => {
    if (disabled || ariaBlocked) {
      event.preventDefault();
      event.stopPropagation();
      return;
    }
    onClick?.(event);
  };

  return (
    <span className={showTip ? "btn-tip-anchor" : ariaBlocked ? "btn-reason-anchor" : "btn-anchor"}>
      <button
        {...rest}
        type={type}
        className={classes}
        disabled={disabled || undefined}
        aria-disabled={ariaBlocked || undefined}
        aria-describedby={describedBy || undefined}
        title={ariaBlocked || showTip ? undefined : (title ?? description)}
        onClick={handleClick}
      >
        {icon}
        {children}
      </button>
      {help ? (
        <span id={reasonId} role={showTip ? "tooltip" : undefined} className={ariaBlocked || showTip ? "sr-only btn-reason" : "sr-only"}>
          {help}
        </span>
      ) : null}
    </span>
  );
}
