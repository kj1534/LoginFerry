import { useEffect, useLayoutEffect, type RefObject } from "react";
import { menuPosition } from "./menuPosition";
import type { MenuItem } from "./Menu";

export function useMenuFocus(
  open: boolean, align: "start" | "end", flatItems: MenuItem[], activeIndex: number,
  setOpen: (open: boolean) => void, setActiveIndex: (index: number) => void,
  popup: RefObject<HTMLDivElement | null>, triggerRef: RefObject<HTMLButtonElement | null>,
  wrapperRef: RefObject<HTMLDivElement | null>, itemRefs: RefObject<(HTMLButtonElement | null)[]>,
) {
  useLayoutEffect(() => {
    const el = popup.current, trigger = triggerRef.current;
    if (!open || !el || !trigger) return;
    const position = () => {
      const rect = trigger.getBoundingClientRect();
      const pos = menuPosition(rect, el.offsetWidth, el.scrollHeight, innerWidth, innerHeight, align);
      el.style.left = pos.left + "px";
      el.style.top = pos.top + "px";
      el.style.maxHeight = pos.maxHeight + "px";
    };
    position();
    const observer = new ResizeObserver(position);
    observer.observe(el);
    observer.observe(trigger);
    const container = trigger.closest(".main-pane,dialog");
    if (container) observer.observe(container);
    const scroll = (e: Event) => {
      if (e.target instanceof Node && !el.contains(e.target)) setOpen(false);
    };
    window.addEventListener("resize", position);
    document.addEventListener("scroll", scroll, true);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", position);
      document.removeEventListener("scroll", scroll, true);
    };
  }, [open, align, flatItems.length]);

  useLayoutEffect(() => {
    if (!open) return;
    if (!flatItems.length) { setOpen(false); triggerRef.current?.focus(); return; }
    if (activeIndex >= flatItems.length) { setActiveIndex(flatItems.length - 1); return; }
    const item = itemRefs.current[activeIndex];
    item?.focus({ preventScroll: true });
    if (item && popup.current) {
      const menu = popup.current;
      if (item.offsetTop < menu.scrollTop) menu.scrollTop = item.offsetTop;
      else if (item.offsetTop + item.offsetHeight > menu.scrollTop + menu.clientHeight)
        menu.scrollTop = item.offsetTop + item.offsetHeight - menu.clientHeight;
    }
  }, [open, activeIndex, flatItems[activeIndex]?.key]);

  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (event: MouseEvent) => {
      const target = event.target;
      if (target instanceof Node && (wrapperRef.current?.contains(target) || popup.current?.contains(target))) return;
      setOpen(false);
    };
    document.addEventListener("mousedown", handlePointerDown);
    return () => document.removeEventListener("mousedown", handlePointerDown);
  }, [open]);

}
