// 桌面偏好：acct 程序路径、Release 仓库、Magpie 标注文件、额度查询超时、离线回退与 Chrome 配置目录。
//
// 校验只在失焦与提交时发生：打开面板不出现红黄提示，改动点「保存设置」才写回后端；
// 异步读回的偏好只在用户还没改动时回填。

import type { CSSProperties } from "react";
import { useEffect, useId, useState } from "react";

import { mapRuntimeError } from "../copy/errorCopy";
import type { UiError } from "../copy/errorCopy";
import type { DesktopPreferences } from "../lib/types";
import { Button, ErrorBlock, InlineNotice, SkeletonGroup } from "../ui";
import { ChromeProfileSection } from "./ChromeProfileSection";
import { LocalAcctField, PathField, useLocalAcctProbe } from "./LocalAcctField";
import { ReleaseRepoField } from "./ReleaseRepoField";

export interface PreferencesPanelProps {
  preferences: DesktopPreferences;
  loading: boolean;
  onUpdatePreferences: (prefs: DesktopPreferences) => Promise<DesktopPreferences>;
}

interface Form {
  local_acct_bin: string;
  release_repo: string;
  magpie_annotations_path: string;
  timeout: string;
  offline_codex_fallback: boolean;
  chrome_profile_overrides: Record<string, string>;
}

const STACK: CSSProperties = { display: "flex", flexDirection: "column", gap: "var(--sp-4)", maxWidth: 560 };
const ROW: CSSProperties = { display: "flex", alignItems: "center", gap: "var(--sp-2)" };

function formFrom(preferences: DesktopPreferences): Form {
  return {
    local_acct_bin: preferences.local_acct_bin ?? "",
    release_repo: preferences.release_repo ?? "",
    magpie_annotations_path: preferences.magpie_annotations_path ?? "",
    timeout: String(preferences.default_quota_timeout_secs),
    offline_codex_fallback: preferences.offline_codex_fallback,
    chrome_profile_overrides: preferences.chrome_profile_overrides,
  };
}

function timeoutProblemOf(raw: string): string | null {
  const value = Number(raw.trim());
  if (raw.trim() === "" || !Number.isFinite(value)) return "请填 5 到 120 之间的秒数";
  if (!Number.isInteger(value)) return "秒数请填整数";
  if (value < 5 || value > 120) return "额度查询超时要在 5 到 120 秒之间";
  return null;
}

export function PreferencesPanel({ preferences, loading, onUpdatePreferences }: PreferencesPanelProps) {
  const [form, setForm] = useState<Form>(() => formFrom(preferences));
  const [dirty, setDirty] = useState(false);
  const [timeoutTouched, setTimeoutTouched] = useState(false);
  const [submitProblem, setSubmitProblem] = useState<string | null>(null);
  const [failure, setFailure] = useState<UiError | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  // 偏好加载完之前与已有手动路径时都不主动探测；首帧未同步到 form 时直接读 preferences.local_acct_bin。
  const effectiveBin = dirty ? form.local_acct_bin : (preferences.local_acct_bin ?? "");
  const localAcctProbe = useLocalAcctProbe(!loading && effectiveBin.trim() === "");
  const timeoutId = useId();
  const timeoutErrorId = useId();

  // 偏好是异步读回来的：晚到的数据只在用户还没改动时回填。
  useEffect(() => {
    if (dirty) return;
    setForm(formFrom(preferences));
  }, [preferences, dirty]);

  const timeoutProblem = timeoutProblemOf(form.timeout);
  const showTimeoutProblem = (timeoutTouched || submitProblem !== null) && timeoutProblem !== null;

  const patch = (next: Partial<Form>) => {
    setForm((previous) => ({ ...previous, ...next }));
    setSubmitProblem(null);
    setDirty(true);
    setSaved(false);
  };

  const save = async () => {
    const problem = timeoutProblemOf(form.timeout);
    setTimeoutTouched(true);
    setSubmitProblem(problem);
    if (problem !== null) return;
    setBusy(true);
    setFailure(null);
    setSaved(false);
    // 空不空按 trim 判，写回的值原样传：末尾带空白的合法路径不能在路上被削掉。
    try {
      const next = await onUpdatePreferences({
        ...preferences,
        local_acct_bin: form.local_acct_bin.trim() === "" ? null : form.local_acct_bin,
        release_repo: form.release_repo.trim() === "" ? null : form.release_repo.trim(),
        magpie_annotations_path:
          form.magpie_annotations_path.trim() === "" ? null : form.magpie_annotations_path,
        default_quota_timeout_secs: Math.round(Number(form.timeout)),
        offline_codex_fallback: form.offline_codex_fallback,
        chrome_profile_overrides: form.chrome_profile_overrides,
      });
      setForm(formFrom(next));
      setDirty(false);
      setSaved(true);
    } catch (error) {
      setFailure(mapRuntimeError(error, "偏好没有保存成功"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section style={STACK}>
      {loading ? (
        <SkeletonGroup lines={4} label="正在读取偏好设置" />
      ) : (
        <>
          <fieldset className="form-stack" disabled={busy}>
            <LocalAcctField value={form.local_acct_bin} {...localAcctProbe}
              onChange={(value) => patch({ local_acct_bin: value })} onFailure={setFailure} />
            <ReleaseRepoField value={form.release_repo}
              onChange={(value) => patch({ release_repo: value })} />
            <PathField label="Magpie 标注文件路径" name="magpie_annotations_path"
              value={form.magpie_annotations_path} hint="留空就用数据目录里的默认标注文件。"
              dialogTitle="选择 Magpie 标注文件"
              afterBrowse={
                <Button variant="ghost" size="sm" onClick={() => patch({ magpie_annotations_path: "" })}
                  disabled={form.magpie_annotations_path === ""}>清除</Button>
              }
              onChange={(value) => patch({ magpie_annotations_path: value })} onFailure={setFailure} />

            <div>
              <label htmlFor={timeoutId} style={{ display: "block", marginBottom: "var(--sp-1)" }}>额度查询超时</label>
              <div style={ROW}>
                <input id={timeoutId} name="default_quota_timeout_secs" className="field-input tabular-nums"
                  style={{ maxWidth: 120 }} type="number" min={5} max={120} step={1}
                  autoComplete="off" value={form.timeout}
                  aria-invalid={showTimeoutProblem || undefined}
                  aria-describedby={showTimeoutProblem ? timeoutErrorId : undefined}
                  onChange={(event) => patch({ timeout: event.target.value })}
                  onBlur={() => setTimeoutTouched(true)} />
                <span>秒</span>
              </div>
              <p className="field-hint tabular-nums">5 到 120 秒；超过这个时间就算这次查询没拿到。</p>
              <p id={timeoutErrorId} className="field-error tabular-nums">
                {showTimeoutProblem ? timeoutProblem : ""}
              </p>
              <span role="alert" className="sr-only">{submitProblem}</span>
            </div>

            <label style={ROW}>
              <input type="checkbox" name="offline_codex_fallback" checked={form.offline_codex_fallback}
                onChange={(event) => patch({ offline_codex_fallback: event.target.checked })} />
              <span>保留上次在线额度。隔离槽遇到超时或网络错误时，可读取同一槽的历史记录。</span>
            </label>

            <ChromeProfileSection
              value={form.chrome_profile_overrides}
              onChange={(next) => patch({ chrome_profile_overrides: next })}
              onFailure={setFailure}
            />

            <div style={ROW}>
              <Button variant="primary" onClick={() => void save()} disabled={busy}>
                {busy ? "正在保存…" : "保存设置"}
              </Button>
              {saved ? <InlineNotice tone="ok">偏好已保存</InlineNotice> : null}
            </div>

            {failure === null ? null : (
              <ErrorBlock title={failure.title} nextAction={failure.nextAction} detail={failure.detail} />
            )}

          </fieldset>
        </>
      )}
    </section>
  );
}
