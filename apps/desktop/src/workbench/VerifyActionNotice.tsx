// 需要账号验证的行内提示条：Google 把凭据拦在账号动作页后面时，行内直接打开或复制验证链接。

import { errorMessage } from "../copy/errorCopy";
import { CHROME_PROFILE_USAGE } from "../lib/chromeProfiles";
import { openInChromeProfile } from "../lib/api";
import { Button } from "../ui";

export interface VerifyActionNoticeProps {
  url: string;
  /** 打开时优先用账号动作页给的邮箱，其次是账号自己的邮箱。 */
  email: string;
  onNote: (text: string, tone: "ok" | "warn") => void;
  onDismiss: () => void;
}

export function VerifyActionNotice({ url, email, onNote, onDismiss }: VerifyActionNoticeProps) {
  const open = async () => {
    try {
      const result = await openInChromeProfile({ email, url });
      if (result.ok) {
        onNote(result.message || "已在 Chrome 中打开验证链接", "ok");
      } else if (result.error_code === "profile_not_found") {
        onNote("没找到匹配的 Chrome 配置，复制链接手动打开", "warn");
      } else {
        onNote(result.message || "没能打开 Chrome", "warn");
      }
    } catch (failure) {
      onNote(errorMessage(failure) || "没能打开 Chrome", "warn");
    }
  };

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(url);
      onNote("已复制验证链接", "ok");
    } catch {
      onNote("没能复制，请手动选中链接", "warn");
    }
  };

  return (
    <div
      role="status"
      style={{
        display: "flex",
        flexWrap: "wrap",
        alignItems: "center",
        gap: "var(--sp-2)",
        padding: "0 var(--sp-2) var(--sp-2)",
        fontSize: "var(--fs-meta)",
      }}
    >
      <span style={{ color: "var(--warn)", whiteSpace: "nowrap" }}>需要账号验证</span>
      <span
        className="verification-url"
        title={url}
        style={{ flex: "1 1 auto", minWidth: 0, color: "var(--ink-tertiary)" }}
      >
        需要账号验证 · <code>{url}</code>
      </span>
      <Button variant="secondary" size="sm" onClick={() => void open()} description={CHROME_PROFILE_USAGE}
        {...(email === "" ? { disabledReason: "这个账号没有邮箱。可以复制验证链接并手动打开。" } : {})}>
        打开验证链接
      </Button>
      <Button variant="ghost" size="sm" onClick={() => void copy()}>
        复制链接
      </Button>
      <Button variant="ghost" size="sm" onClick={onDismiss}>
        关闭
      </Button>
    </div>
  );
}
