import { useProfiles, refreshProfiles } from "../state/preferences";
// Chrome 配置目录绑定：按 AGY 账号邮箱列出已绑定目录，可以重新选择或清除。
//
// 偏好里存的是 Chrome 个人资料目录名（如 `Profile 1`），目录选择器返回完整路径时取最后一段。

import { useState } from "react";

import { mapRuntimeError } from "../copy/errorCopy";
import type { UiError } from "../copy/errorCopy";
import { pickFilesystemPath } from "../lib/api";
import { CHROME_PROFILE_USAGE, findChromeProfile } from "../lib/chromeProfiles";
import { Button } from "../ui";

export interface ChromeProfileSectionProps {
  value: Record<string, string>;
  onChange: (value: Record<string, string>) => void;
  onFailure: (failure: UiError) => void;
}

const ROW = { display: "flex", alignItems: "center", gap: "var(--sp-2)", minWidth: 0 } as const;

export function ChromeProfileSection({ value, onChange, onFailure }: ChromeProfileSectionProps) {
  const [picking, setPicking] = useState<string | null>(null);
  const { profiles: chromeProfiles, status } = useProfiles();
  const entries = Object.entries(value).sort(([left], [right]) => left.localeCompare(right));

  const update = (email: string, directory: string | null) => {
    const next = { ...value };
    if (directory === null) delete next[email];
    else next[email] = directory;
    onChange(next);
  };

  const pick = async (email: string) => {
    setPicking(email);
    try {
      const picked = await pickFilesystemPath({
        kind: "directory",
        title: `为 ${email} 选择 Chrome 配置目录`,
      });
      if (picked === null) return;
      const profiles = await refreshProfiles();
      const profile = findChromeProfile(picked, profiles);
      if (profile === undefined) {
        onFailure(mapRuntimeError("所选目录名不在本机的 Chrome 个人资料列表中。", "请选择 Chrome 中已有的个人资料目录"));
        return;
      }
      update(email, profile.directory_name);
    } catch (error) {
      onFailure(mapRuntimeError(error, "没能选择目录"));
    } finally {
      setPicking(null);
    }
  };

  return (
    <div>
      <h3>Chrome 配置目录</h3>
      <p className="field-hint">{CHROME_PROFILE_USAGE} 已绑定的目录失效时，Chrome 不会改用邮箱匹配。改完点「保存设置」生效。</p>
      {status === "error" && <p role="alert">没能读取 Chrome 个人资料</p>}
      <Button size="sm" disabled={status === "loading"} onClick={() => void refreshProfiles().catch(() => undefined)}>刷新个人资料</Button>
      {entries.length === 0 ? (
        <p className="field-hint">还没有绑定目录。未绑定时会按账号邮箱匹配，也可以在设备工作台的 AGY 账号菜单里指定。</p>
      ) : (
        <ul style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
          {entries.map(([email, directory]) => (
            <li key={email} style={ROW}>
              <span className="truncate" style={{ flex: "1 1 auto" }} title={email}>
                {email}
              </span>
              <select className="field-select" aria-label={`为 ${email} 选择 Chrome 配置目录`}
                title={directory} value={directory} disabled={chromeProfiles.length === 0 || picking !== null}
                onChange={(event) => update(email, event.target.value)}>
                {chromeProfiles.some((profile) => profile.directory_name === directory) ? null
                  : <option value={directory} disabled>{directory}（未找到）</option>}
                {chromeProfiles.map((profile) => <option key={profile.directory_name} value={profile.directory_name}>
                  {profile.display_name} · {profile.directory_name}
                </option>)}
              </select>
              <Button variant="ghost" size="sm" onClick={() => void pick(email)} disabled={picking !== null}>
                选择目录…
              </Button>
              <Button variant="ghost" size="sm" disabled={picking !== null} onClick={() => update(email, null)}>
                清除
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
