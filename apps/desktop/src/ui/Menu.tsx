import { createPortal } from "react-dom";
import { useMenuFocus } from "./useMenuFocus";
import type { KeyboardEvent, ReactNode } from "react";
import { useId, useMemo, useRef, useState } from "react";
import { MoreHorizontal } from "lucide-react";

export type MenuItem = {
  key: string;
  label: ReactNode;
  icon?: ReactNode;
  /** 主文字下方的小字说明；存在时该项高度自适应。 */
  subtitle?: string;
  description?: string;
  onSelect: () => void;
  /** 该项被禁用时的人话原因，同时作为悬停提示。 */
  disabledReason?: string;
};

export type MenuGroup = {
  kind: "group";
  key: string;
  label: string;
  items: ReadonlyArray<MenuItem>;
};

/** 分隔线：`key` 缺省时用相邻项推导，不用数组下标当 key。 */
export type MenuSeparator = { kind: "separator"; key?: string };
export type MenuEntry = MenuItem | MenuSeparator | MenuGroup;

export type MenuProps = {
  items: ReadonlyArray<MenuEntry>;
  /** 触发按钮的可访问名称，例如「更多操作」。 */
  label: string;
  /** 自定义触发内容，默认 `⋯` 图标。 */
  trigger?: ReactNode;
  align?: "start" | "end";
  className?: string;
};

const isSeparator = (entry: MenuEntry): entry is MenuSeparator => "kind" in entry && entry.kind === "separator";
const isGroup = (entry: MenuEntry): entry is MenuGroup => "kind" in entry && entry.kind === "group";

/** 分隔线的 key：优先自己的 key，其次前后相邻项，最后才退回位置。 */
function separatorKey(items: ReadonlyArray<MenuEntry>, position: number): string {
  const anchor = items[position]?.key ?? items[position - 1]?.key ?? items[position + 1]?.key ?? String(position);
  return `separator-${anchor}`;
}

/**
 * `⋯` 弹出菜单：`role="menu"` + 漫游焦点，Up/Down/Home/End/Esc/Tab/点击外部关闭，
 * 关闭后焦点回到触发按钮。
 */
export function Menu({ items, label, trigger, align = "end", className }: MenuProps) {
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);
  const baseId = useId();
  const popup = useRef<HTMLDivElement>(null);
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const flatItems = useMemo(() => {
    const collected: MenuItem[] = [];
    for (const entry of items) {
      if (isSeparator(entry)) continue;
      if (isGroup(entry)) collected.push(...entry.items);
      else collected.push(entry);
    }
    return collected;
  }, [items]);

  useMenuFocus(open, align, flatItems, activeIndex, setOpen, setActiveIndex, popup, triggerRef, wrapperRef, itemRefs);

  const close = (restore: boolean) => { setOpen(false); if (restore) triggerRef.current?.focus(); };

  const activate = (item: MenuItem) => {
    if (item.disabledReason) return;
    close(true);
    item.onSelect();
  };

  const move = (delta: number) => {
    const count = flatItems.length;
    if (count > 0) setActiveIndex((current) => (current + delta + count) % count);
  };

  const handleMenuKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const key = event.key;
    if (key === "ArrowDown") move(1);
    else if (key === "ArrowUp") move(-1);
    else if (key === "Home") setActiveIndex(0);
    else if (key === "End") setActiveIndex(Math.max(0, flatItems.length - 1));
    else if (key === "Escape" || key === "Tab") close(true);
    else return;
    if (key !== "Tab") event.preventDefault();
  };

  const renderItem = (item: MenuItem) => {
    const index = flatItems.findIndex((candidate) => candidate.key === item.key);
    // 目录名可能含空格，不能直接用作 ARIA 的 ID 引用。
    const labelId = `${baseId}-label-${index}`;
    const reasonId = `${baseId}-reason-${index}`;
    const disabled = Boolean(item.disabledReason);
    const description = item.description ?? item.subtitle;
    const descriptionId = `${baseId}-description-${index}`;
    return (
      <button
        key={item.key}
        ref={(element) => {
          itemRefs.current[index] = element;
        }}
        type="button"
        role="menuitem"
        className={description === undefined && !disabled ? "popover-menu-item" : "popover-menu-item popover-menu-item--sub"}
        tabIndex={-1}
        aria-labelledby={labelId}
        aria-disabled={disabled || undefined}
        aria-describedby={[description ? descriptionId : null, disabled ? reasonId : null].filter(Boolean).join(" ") || undefined}
        title={item.disabledReason ?? description}
        onFocus={() => setActiveIndex(index)}
        onClick={() => activate(item)}
      >
        {item.icon}
        <span className="popover-menu-label">
          <span id={labelId} className="truncate">{item.label}</span>
          {description ? <span id={descriptionId} className="popover-menu-sub">{description}</span> : null}
          {disabled ? <span id={reasonId} className="popover-menu-sub">{item.disabledReason}</span> : null}
        </span>
      </button>
    );
  };

  return (
    <div
      ref={wrapperRef}
      className={className}
      style={{ position: "relative", display: "inline-flex" }}
    >
      <button
        ref={triggerRef}
        type="button"
        className="btn btn--ghost btn--sm"
        aria-haspopup="menu"
        aria-expanded={open} aria-controls={open ? baseId : undefined}
        aria-label={label}
        onClick={() => {
          setActiveIndex(0);
          setOpen((current) => !current);
        }}
        onKeyDown={(event) => {
          if (!["ArrowDown", "ArrowUp"].includes(event.key) || open) return;
          event.preventDefault();
          setActiveIndex(event.key === "ArrowUp" ? flatItems.length - 1 : 0);
          setOpen(true);
        }}
      >
        {trigger ?? <MoreHorizontal size={16} aria-hidden="true" />}
      </button>

      {open ? createPortal(
        <div id={baseId} ref={popup} onClick={event => event.stopPropagation()}
          role="menu"
          aria-label={label}
          className="popover-menu"
          onKeyDown={handleMenuKeyDown}
        >
          {items.map((entry, position) => {
            if (isSeparator(entry)) {
              return <div key={separatorKey(items, position)} role="separator" className="popover-menu-sep" />;
            }
            if (isGroup(entry)) {
              return (
                <div key={entry.key} role="group" aria-label={entry.label}>
                  <div role="presentation" className="popover-menu-group-label">
                    {entry.label}
                  </div>
                  {entry.items.map(renderItem)}
                </div>
              );
            }
            return renderItem(entry);
          })}
        </div>, triggerRef.current?.closest("dialog") ?? document.body
      ) : null}
    </div>
  );
}
