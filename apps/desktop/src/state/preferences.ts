import { useEffect, useState, useSyncExternalStore } from "react";
import { getPreferences, listChromeProfiles, updatePreferences } from "../lib/api";
import type { ChromeProfileInfo, DesktopPreferences } from "../lib/types";
import { serialQueue } from "./roster";
import { snapshotStore } from "./snapshotStore";

export function mergePreferences(latest: DesktopPreferences, before: DesktopPreferences, draft: DesktopPreferences) {
  const result = { ...latest };
  for (const key of Object.keys(draft) as (keyof DesktopPreferences)[]) {
    if (key !== "chrome_profile_overrides" && before[key] !== draft[key]) Object.assign(result, { [key]: draft[key] });
  }
  const overrides = { ...latest.chrome_profile_overrides };
  const initial = before.chrome_profile_overrides, changes = draft.chrome_profile_overrides;
  for (const email of new Set([...Object.keys(initial), ...Object.keys(changes)])) {
    if (initial[email] === changes[email]) continue;
    const key = email.trim().toLowerCase();
    for (const existing of Object.keys(overrides)) if (existing.trim().toLowerCase() === key) delete overrides[existing];
    if (changes[email]) overrides[key] = changes[email];
  }
  return { ...result, chrome_profile_overrides: overrides };
}

const enqueue = serialQueue();
export function usePreferences(fallback: DesktopPreferences) {
  const [preferences, setPreferences] = useState(fallback);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let active = true;
    void getPreferences().then(value => {
      if (active) { setPreferences(value); setError(false); }
    }, () => { if (active) setError(true); }).finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [attempt]);

  const save = (draft: DesktopPreferences) => enqueue(async () => {
    if (loading || error) throw new Error("请先重新读取桌面偏好");
    const latest = await getPreferences();
    const saved = await updatePreferences(mergePreferences(latest, preferences, draft));
    setPreferences(saved);
    snapshotStore.bumpOperationsVersion();
    if (saved.local_acct_bin !== preferences.local_acct_bin ||
        saved.magpie_annotations_path !== preferences.magpie_annotations_path) void snapshotStore.refreshAllState();
    return saved;
  });
  return { preferences, loading, error, save, retry: () => { setLoading(true); setAttempt(n => n + 1); } };
}

type Profiles = { status: "idle" | "loading" | "ready" | "error"; profiles: ChromeProfileInfo[] };
let current: Profiles = { status: "idle", profiles: [] };
let seq = 0;
const listeners = new Set<() => void>();
function publish(next: Profiles) {
  current = next;
  listeners.forEach(listener => listener());
}
export async function refreshProfiles() {
  const ticket = ++seq;
  publish({ status: "loading", profiles: current.profiles });
  try {
    const profiles = await listChromeProfiles();
    if (ticket === seq) publish({ status: "ready", profiles });
    return profiles;
  } catch (error) {
    if (ticket === seq) publish({ status: "error", profiles: [] });
    throw error;
  }
}
const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };
export function useProfiles() {
  useEffect(() => {
    if (current.status === "idle") void refreshProfiles().catch(() => undefined);
  }, []);
  return useSyncExternalStore(subscribe, () => current);
}
