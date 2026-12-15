import type { ReactNode } from "react";
import { useEffect, useId, useState } from "react";

import { mapRuntimeError } from "../copy/errorCopy";
import type { UiError } from "../copy/errorCopy";
import { detectLocalAcct, pickFilesystemPath } from "../lib/api";
import type { LocalAcctProbe } from "../lib/types";
import { Button } from "../ui";

interface LocalAcctDetection {
  probe: LocalAcctProbe | null;
  probing: boolean;
  reprobe: () => void;
}

/**
 * 本机 acct 探测：`enabled` 为假（偏好未读完，或用户已手动指定路径）时不开跑，
 * 既不在读偏好期间抢跑，也不在已有路径时白跑一次探测；`reprobe` 总能重跑。
 */
export function useLocalAcctProbe(enabled: boolean): LocalAcctDetection {
  const [probe, setProbe] = useState<LocalAcctProbe | null>(null);
  const [probing, setProbing] = useState(true);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    setProbing(true);
    const run = async () => {
      try {
        const result = await detectLocalAcct();
        if (!cancelled) setProbe(result);
      } catch {
        if (!cancelled) setProbe(null);
      } finally {
        if (!cancelled) setProbing(false);
      }
    };
    void run();
    return () => { cancelled = true; };
  }, [attempt, enabled]);

  const reprobe = () => {
    setProbing(enabled);
    setAttempt((current) => current + 1);
  };
  return { probe, probing, reprobe };
}

interface PathFieldActions {
  value: string;
  onChange: (value: string) => void;
  onFailure: (failure: UiError) => void;
}

interface PathFieldProps extends PathFieldActions {
  label: string;
  name: string;
  dialogTitle: string;
  placeholder?: string;
  hint?: ReactNode;
  beforeBrowse?: ReactNode;
  afterBrowse?: ReactNode;
}

export function PathField({
  label, name, dialogTitle, placeholder = "未设置", hint, beforeBrowse, afterBrowse, value, onChange, onFailure,
}: PathFieldProps) {
  const id = useId();
  const hintId = `${id}-hint`;
  const [busy, setBusy] = useState(false);
  const pick = async () => {
    setBusy(true);
    try {
      const picked = await pickFilesystemPath({ kind: "file", title: dialogTitle, default_path: value || null });
      if (picked !== null) onChange(picked);
    } catch (error) {
      onFailure(mapRuntimeError(error, "没能选择路径"));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div>
      <label htmlFor={id} style={{ display: "block", marginBottom: "var(--sp-1)" }}>{label}</label>
      <div style={{ display: "flex", alignItems: "center", gap: "var(--sp-2)" }}>
        <input id={id} name={name} className="field-input" readOnly value={value}
          placeholder={placeholder} title={value} autoComplete="off"
          aria-describedby={hint == null ? undefined : hintId} />
        {beforeBrowse}
        <Button variant="secondary" size="sm" onClick={() => void pick()} disabled={busy}>
          {busy ? "选择中…" : "浏览…"}
        </Button>
        {afterBrowse}
      </div>
      {hint == null ? null : (
        <p id={hintId} className="field-hint" style={{ overflowWrap: "anywhere" }}>{hint}</p>
      )}
    </div>
  );
}

function probeHint(probe: LocalAcctProbe | null, probing: boolean): string {
  if (probing) return "正在检查本机组件…";
  if (probe === null) return "检查失败，请重试或选择已有程序。";
  if (probe.found) return `${probe.version ?? "未能读取版本"} · ${probe.path}`;
  return "请浏览并选择已有的 acct，或重新安装完整的桌面程序。";
}

export function LocalAcctField({ probe, probing, reprobe, value, onChange, onFailure }: LocalAcctDetection & PathFieldActions) {
  const automatic = value.trim() === "";
  return (
    <PathField label="本机组件 acct" name="local_acct_bin" dialogTitle="选择 acct 可执行文件"
      value={automatic ? "" : value} placeholder="自动使用随附组件，未找到时检查系统路径"
      onChange={onChange} onFailure={onFailure}
      hint={automatic ? <span className="tabular-nums" role="status">{probeHint(probe, probing)}</span> : null}
      beforeBrowse={automatic ? (
        <Button variant="ghost" size="sm" onClick={reprobe} disabled={probing}>重新检查</Button>
      ) : null}
      afterBrowse={automatic ? null : (
        <Button variant="ghost" size="sm" onClick={() => onChange("")}>恢复自动</Button>
      )}
    />
  );
}
