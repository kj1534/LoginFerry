import type { AccountProvider, SwitchScope } from "../lib/types";

export function ImpactNote({ provider, scope, alias }: {
  provider: AccountProvider;
  scope: SwitchScope | null;
  alias: string;
}) {
  if (!alias) return null;
  const text = provider === "agy"
    ? "切换会重启此设备上运行中的 AGY 服务，进行中的任务可能中断。"
    : scope === "headless-default"
      ? "新建任务选择 default 时会使用这个槽。已绑定的任务和共用登录保持不变。"
      : "桌面和命令行将共用目标账号。各隔离槽仍使用原来的账号。";
  return <p>{text}</p>;
}
