import type { AccountEntry, AccountProvider, ManagedNode, QuotaData, SwitchScope } from "../lib/types";


export type SwitchDrawerProps = {
  node: ManagedNode; provider: AccountProvider; scope: SwitchScope | null;
  alias: string;
  currentAlias: string | null;
  quota: QuotaData | null;
  targetAccount: AccountEntry | null;
  /** 每次打开的唯一标记：状态隔离与首次预检去重都靠它。 */
  openNonce: number;
  onClose: () => void;
  /** 切换结束（成功或失败）后定向刷新该设备。 */
  onSwitched: (nodeId: string) => void;
};
