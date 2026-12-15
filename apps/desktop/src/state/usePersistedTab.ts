// 上次选中的 Tab 持久化：读写都走防御式分支，隐私模式或配额满时安静退回默认值。

import { useCallback, useState } from "react";

function storage(): Storage | null {
  try {
    return typeof localStorage === "undefined" ? null : localStorage;
  } catch {
    return null;
  }
}

/** 读取持久化的 Tab；值不在允许集合里时返回 `fallback`。 */
export function readPersistedTab<T extends string>(
  storageKey: string,
  allowed: readonly T[],
  fallback: T,
): T {
  const store = storage();
  if (store === null) {
    return fallback;
  }
  try {
    const raw = store.getItem(storageKey);
    return allowed.find((value) => value === raw) ?? fallback;
  } catch {
    return fallback;
  }
}

export function persistTab<T extends string>(storageKey: string, value: T): void {
  const store = storage();
  if (store === null) {
    return;
  }
  try {
    store.setItem(storageKey, value);
  } catch {
    // 写不进去也不影响本次会话内的切换。
  }
}

export function usePersistedTab<T extends string>(
  storageKey: string,
  allowed: readonly T[],
  fallback: T,
): [T, (next: T) => void] {
  const [value, setValue] = useState<T>(() => readPersistedTab(storageKey, allowed, fallback));
  const select = useCallback(
    (next: T) => {
      if (!allowed.includes(next)) {
        return;
      }
      setValue(next);
      persistTab(storageKey, next);
    },
    [storageKey, allowed],
  );
  return [value, select];
}
