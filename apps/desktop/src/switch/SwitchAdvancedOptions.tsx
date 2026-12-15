// 折叠的「高级选项」：只放真正会写进请求的可调项。
//
// `expected_endpoint` 不在这里：它始终原样透传当前设备的连接地址，不是可编辑字段。

import { useId, useState } from "react";

import { STATE_BACKEND_LABEL } from "../copy/glossary";
import type { AccountProvider, SourceOwnerCandidate, StateBackend, SwitchScope } from "../lib/types";

/** 下拉里「自己填 owner」的哨兵值：候选列表里的 owner 不会长成这样。 */
export const CUSTOM_SOURCE = "__custom__";

export type SwitchAdvancedOptionsProps = {
  provider: AccountProvider;
  scope: SwitchScope | null;
  sourceOwner: string;
  stateBackend: StateBackend | "";
  forceStopExternal: boolean;
  /** `service codex status` 读到的凭据来源候选；拿不到时为空数组。 */
  sources?: readonly SourceOwnerCandidate[];
  onSourceOwner: (value: string) => void;
  onStateBackend: (value: StateBackend | "") => void;
  onForceStopExternal: (value: boolean) => void;
};

const BACKEND_OPTIONS: ReadonlyArray<{ value: StateBackend | ""; label: string }> = [
  { value: "", label: "跟随默认" },
  { value: "sqlite", label: STATE_BACKEND_LABEL.sqlite },
  { value: "json", label: STATE_BACKEND_LABEL.json },
];

/** `service codex status` 的 `details.sources`：形状不对就当没有候选，不抛错。 */
export function codexSourceCandidates(details: unknown): SourceOwnerCandidate[] {
  const raw = (details as { sources?: unknown } | null | undefined)?.sources;
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (item): item is SourceOwnerCandidate =>
      typeof item === "object" && item !== null && typeof (item as SourceOwnerCandidate).owner === "string",
  );
}

/** 候选项文案：别名优先，带上邮箱与项目数，方便分辨同名 owner。 */
export function sourceOwnerLabel(source: SourceOwnerCandidate): string {
  const name = source.alias ?? source.owner;
  const email = source.email === null || source.email === "" ? "" : ` (${source.email})`;
  return `${name}${email} · 本地 ${source.local_projects} / 远端 ${source.remote_projects}`;
}

/** 下拉该选中哪一项：手填的 owner 不在候选里时落到「自定义输入…」。 */
export function sourceSelectValue(
  sourceOwner: string,
  sources: readonly SourceOwnerCandidate[],
  custom: boolean,
): string {
  if (custom) return CUSTOM_SOURCE;
  if (sourceOwner === "") return "";
  return sources.some((source) => source.owner === sourceOwner) ? sourceOwner : CUSTOM_SOURCE;
}

export function SwitchAdvancedOptions({
  provider,
  scope,
  sourceOwner,
  stateBackend,
  forceStopExternal,
  sources = [],
  onSourceOwner,
  onStateBackend,
  onForceStopExternal,
}: SwitchAdvancedOptionsProps) {
  const sourceId = useId();
  const backendId = useId();
  /** 用户显式选了「自定义输入…」：清空 owner 之后下拉仍停在这一项。 */
  const [custom, setCustom] = useState(false);
  const headless = provider === "codex" && scope === "headless-default";
  const sourceValue = sourceSelectValue(sourceOwner, sources, custom);

  return (
    <details>
      <summary style={{ cursor: "pointer", color: "var(--ink-secondary)" }}>高级选项</summary>
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: "var(--sp-3)",
          paddingTop: "var(--sp-3)",
        }}
      >
        {provider === "agy" ? (
          <label style={{ display: "flex", alignItems: "center", gap: "var(--sp-2)" }}>
            <input
              type="checkbox"
              checked={forceStopExternal}
              onChange={(event) => onForceStopExternal(event.target.checked)}
            />
            强制停止外部 AGY 进程
          </label>
        ) : headless ? (
          <p className="field-hint">
            隔离运行槽只切换默认账号，不需要选凭据来源或状态存储方式。
          </p>
        ) : (
          <>
            <div>
              <label htmlFor={sourceId} style={{ display: "block", marginBottom: "var(--sp-1)" }}>
                工作区来源
              </label>
              <select
                id={sourceId}
                className="field-select"
                value={sourceValue}
                title="工作区来源"
                onChange={(event) => {
                  const next = event.target.value;
                  setCustom(next === CUSTOM_SOURCE);
                  onSourceOwner(next === CUSTOM_SOURCE ? "" : next);
                }}
              >
                <option value="">自动推算（默认）</option>
                {sources.map((source) => (
                  <option key={source.owner} value={source.owner}>
                    {sourceOwnerLabel(source)}
                  </option>
                ))}
                <option value={CUSTOM_SOURCE}>自定义输入…</option>
              </select>
              {sourceValue === CUSTOM_SOURCE ? (
                <input
                  name="source_owner"
                  className="field-input"
                  aria-label="自定义工作区来源"
                  placeholder="填写 owner ID"
                  value={sourceOwner}
                  spellCheck={false}
                  autoComplete="off"
                  style={{ marginTop: "var(--sp-2)" }}
                  onChange={(event) => onSourceOwner(event.target.value)}
                />
              ) : null}
              <p className="field-hint">不确定就先留空，切换前检查会按设备上的实际来源推算。</p>
            </div>
            <div>
              <label htmlFor={backendId} style={{ display: "block", marginBottom: "var(--sp-1)" }}>
                状态存储方式
              </label>
              <select
                id={backendId}
                className="field-select"
                value={stateBackend}
                title="状态存储方式"
                onChange={(event) => onStateBackend(event.target.value as StateBackend | "")}
              >
                {BACKEND_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
          </>
        )}
      </div>
    </details>
  );
}
