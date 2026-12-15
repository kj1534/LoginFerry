import { useState } from "react";
import type { DesktopUpdates } from "../state/desktopUpdates";
import { Button, Dialog } from "../ui";

export function UpdateSection({ updates }: { updates: DesktopUpdates }) {
  const { info, failure, version, progress, phase } = updates;
  const [confirm, setConfirm] = useState(false);
  const installing = phase === "installing";
  const status = !info ? "正在读取版本…" : !info.updater ? "此版本未配置签名更新，请使用发布者提供的安装包。"
    : phase === "checking" ? "正在检查更新…" : phase === "installed" ? "已交给安装程序。请按安装窗口提示操作。"
    : version ? "可更新到 " + version : phase === "checked" ? "已是最新版本。" : "使用发布者的签名验证安装包。";
  return <section className="settings-section">
    <h2>桌面更新</h2>
    <div className="setting-row">
      <div><strong>LoginFerry（号渡） {info?.version}</strong>
        <p role="status" className={failure ? "field-error" : "field-hint"}>{failure || status}</p>
      </div>
      {info?.updater && <div className="inline-actions">
        <Button onClick={() => void updates.check()} disabled={phase === "checking" || installing}>检查更新</Button>
        {version && phase === "checked" && <Button variant="primary" onClick={() => setConfirm(true)}>更新到 {version}</Button>}
      </div>}
    </div>
    {(confirm || installing) && <Dialog title={installing ? "正在更新桌面端" : "更新到 " + version}
      canClose={!installing} onClose={() => setConfirm(false)} footer={installing ? null : <>
        <Button onClick={() => setConfirm(false)}>取消</Button>
        <Button variant="primary" onClick={() => { setConfirm(false); void updates.install(); }}>下载并安装</Button>
      </>}>
      {installing ? <div role="status">
        <p>{progress ? "已下载 " + (progress.downloaded / 1048576).toFixed(1) + " MB" : "正在连接发布服务…"}</p>
        <progress aria-label="安装包下载进度" max={progress?.total || 1} value={progress?.total ? progress.downloaded : undefined} />
        <p className="field-hint">校验签名后会自动打开安装程序。</p>
      </div> : <p>下载并验证安装包后，应用会退出并启动安装程序。现有账号和设置会保留。请先完成当前操作。</p>}
    </Dialog>}
  </section>;
}
