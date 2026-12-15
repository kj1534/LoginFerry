// 离线回退提示：整台设备连不上、但设置里允许显示上次快照时，说明这些数字有多旧。

import { isStaleTimestamp, formatClockTime } from "../lib/format";
import { InlineNotice } from "../ui";

export interface CacheNoticeProps {
  /** 上次成功记录的观测时间；缺失时只说明「上次成功读取」，不编造时间。 */
  recordedAt: string | null;
}

/** `formatClockTime` 在时间戳缺失或非法时给出的占位符。 */
const MISSING_TIME = "—";

/** 中性提示，不算告警：设备离线既不进待恢复，也不标红。 */
export function CacheNotice({ recordedAt }: CacheNoticeProps) {
  const when = formatClockTime(recordedAt);
  return (
    <InlineNotice tone="sunken" truncate>
      {when === MISSING_TIME
        ? "设备离线，显示的是上次成功读取的记录"
         : isStaleTimestamp(recordedAt) ? "设备离线，缓存记录已超过 1 天" : `设备离线，以下是 ${when} 的记录`}
    </InlineNotice>
  );
}
