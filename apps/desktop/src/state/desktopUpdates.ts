import { useEffect, useRef, useState } from "react";
import { Channel } from "@tauri-apps/api/core";
import { ipcCall } from "../lib/ipc";
import { getNodeLock } from "./useNodeLock";
import { snapshotStore } from "./snapshotStore";

type DesktopInfo = { version: string; tray: boolean; updater: boolean };
type Progress = { downloaded: number; total: number | null };

export function useDesktopUpdates(checkOnLaunch: boolean | undefined) {
  const [info, setInfo] = useState<DesktopInfo | null>(null);
  const [failure, setFailure] = useState("");
  const [version, setVersion] = useState<string | null>(null);
  const [phase, setPhase] = useState<"idle" | "checking" | "checked" | "installing" | "installed">("idle");
  const [progress, setProgress] = useState<Progress | null>(null);
  const active = useRef(false);
  const launched = useRef(false);

  useEffect(() => {
    let current = true;
    ipcCall<DesktopInfo>("desktop_info").then(result => {
      if (current) setInfo(result);
    }, () => { if (current) setFailure("未能读取桌面版本，请重新打开应用。"); });
    return () => { current = false; };
  }, []);

  const check = async (background = false) => {
    if (active.current || !info?.updater) return;
    active.current = true;
    setPhase("checking");
    setFailure("");
    setVersion(null);
    try {
      const next = await ipcCall<string | null>("check_desktop_update");
      setVersion(next);
      setPhase("checked");
      if (next && background) snapshotStore.setBackgroundNotice({
        tone: "ok", text: "发现桌面版 " + next + "。可在「设备与设置 → 维护」中更新。",
      });
    } catch (error) {
      setFailure(String(error));
      setPhase("idle");
    } finally { active.current = false; }
  };

  useEffect(() => {
    if (launched.current || !info || checkOnLaunch === undefined) return;
    launched.current = true;
    if (checkOnLaunch) void check(true);
  }, [info, checkOnLaunch]);

  const install = async () => {
    if (!version || active.current || !info?.updater) return;
    if (snapshotStore.getState().nodes.some(node => getNodeLock(node.id))) {
      setFailure("还有设备在执行操作，请等操作结束后再更新。");
      return;
    }
    active.current = true;
    setFailure("");
    setProgress(null);
    setPhase("installing");
    try {
      const progress = new Channel<Progress>(value => setProgress(value));
      await ipcCall("install_desktop_update", { version, progress });
      setPhase("installed");
    } catch (error) {
      setFailure(String(error));
      setPhase("checked");
    } finally { active.current = false; }
  };
  return { info, failure, version, progress, phase, install, check };
}

export type DesktopUpdates = ReturnType<typeof useDesktopUpdates>;
