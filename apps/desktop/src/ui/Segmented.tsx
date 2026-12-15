import type { KeyboardEvent, ReactNode } from "react";
import { useEffect, useRef } from "react";

export type SegmentedOption<T extends string = string> = {
  value: T;
  label: ReactNode;
};

type BaseProps<T extends string> = {
  value: T;
  options: ReadonlyArray<SegmentedOption<T>>;
  onChange: (value: T) => void;
  /** 控件组的无障碍名称，例如「额度视图」。 */
  label: string;
  className?: string;
};

export type SegmentedTabsProps<T extends string> = BaseProps<T> & {
  /** 额外支持 Ctrl+1/2/3 快速切换前三个选项。 */
  enableNumberShortcuts?: boolean;
  panelId: string;
};

export type SegmentedRadioProps<T extends string> = BaseProps<T>;

function joinClasses(parts: Array<string | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

function resolveTarget(
  key: string,
  currentIndex: number,
  count: number,
  keys: ReadonlyArray<string>,
): number {
  if (key === keys[0]) return (currentIndex + 1) % count;
  if (key === keys[1]) return (currentIndex - 1 + count) % count;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  return -1;
}

/**
 * 视图切换分段控件：`role="tablist"` + 方向键 / Home / End 漫游焦点。
 */
export function SegmentedTabs<T extends string>({
  value,
  options,
  onChange,
  label,
  className,
  enableNumberShortcuts = false, panelId,
}: SegmentedTabsProps<T>) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const selectedIndex = Math.max(
    0,
    options.findIndex((option) => option.value === value),
  );

  const focusOption = (index: number) => {
    const option = options[index];
    if (!option) return;
    refs.current[index]?.focus();
    if (option.value !== value) onChange(option.value);
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const index = resolveTarget(event.key, selectedIndex, options.length, [
      "ArrowRight",
      "ArrowLeft",
    ]);
    if (index < 0) return;
    event.preventDefault();
    focusOption(index);
  };

  useEffect(() => {
    if (!enableNumberShortcuts) return;
    const handleShortcut = (event: globalThis.KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || document.querySelector("dialog[open], [role=menu]") ||
          (event.target instanceof HTMLElement && (event.target.isContentEditable || event.target.closest("textarea,select,input")))) return;
      if (!event.ctrlKey || event.altKey || event.metaKey || event.shiftKey) return;
      const slot = Number(event.key);
      if (!Number.isInteger(slot) || slot < 1 || slot > Math.min(3, options.length)) return;
      const option = options[slot - 1];
      if (!option) return;
      event.preventDefault();
      onChange(option.value);
    };
    window.addEventListener("keydown", handleShortcut);
    return () => window.removeEventListener("keydown", handleShortcut);
  }, [enableNumberShortcuts, onChange, options]);

  return (
    <div
      role="tablist"
      aria-label={label}
      className={joinClasses(["segmented", "segmented--tabs", className])}
      onKeyDown={handleKeyDown}
    >
      {options.map((option, index) => {
        const selected = option.value === value;
        return (
          <button
            key={option.value}
            ref={(element) => {
              refs.current[index] = element;
            }}
            type="button"
            role="tab" id={panelId + "-" + option.value} aria-controls={panelId}
            aria-selected={selected}
            tabIndex={selected ? 0 : -1}
            className="segmented-item"
            onClick={() => onChange(option.value)}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}

/**
 * 值选择分段控件：`role="radiogroup"`，左右方向键切换并即时生效。
 */
export function SegmentedRadio<T extends string>({
  value,
  options,
  onChange,
  label,
  className,
}: SegmentedRadioProps<T>) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const checkedIndex = Math.max(
    0,
    options.findIndex((option) => option.value === value),
  );

  const focusOption = (index: number) => {
    const option = options[index];
    if (!option) return;
    refs.current[index]?.focus();
    if (option.value !== value) onChange(option.value);
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const index = resolveTarget(event.key === "ArrowDown" ? "ArrowRight" : event.key === "ArrowUp" ? "ArrowLeft" : event.key, checkedIndex, options.length, [
      "ArrowRight",
      "ArrowLeft",
    ]);
    if (index < 0) return;
    event.preventDefault();
    focusOption(index);
  };

  return (
    <div
      role="radiogroup"
      aria-label={label}
      className={joinClasses(["segmented", "segmented--radio", className])}
      onKeyDown={handleKeyDown}
    >
      {options.map((option, index) => {
        const checked = option.value === value;
        return (
          <button
            key={option.value}
            ref={(element) => {
              refs.current[index] = element;
            }}
            type="button"
            role="radio"
            aria-checked={checked}
            tabIndex={checked ? 0 : -1}
            className="segmented-item"
            onClick={() => onChange(option.value)}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}
