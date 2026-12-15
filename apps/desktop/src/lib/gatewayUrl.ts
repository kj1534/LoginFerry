// Magpie 网关地址归一化：与 Rust `acct_transport::fleet::{normalize_gateway_url,
// is_loopback_gateway}` 同一口径，前后端算出的去重键才会一致。

const DEFAULT_PORT: Record<string, string> = { "http:": "80", "https:": "443" };

/** 一次解析的结果：归一化地址 + 回环标记，供去重键与展示共用。 */
export interface ParsedGatewayUrl {
  /** `scheme//host[:port]/path`：主机小写、去掉默认端口与末尾 `/`、丢掉查询串。 */
  url: string;
  /** 回环网关只属于各自那台设备。 */
  loopback: boolean;
}

/** 回环主机名：`localhost`、`127.x.x.x` 与 `::1`。 */
function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  return bare === "localhost" || bare === "::1" || /^127(\.\d{1,3}){3}$/.test(bare);
}

/**
 * 解析并归一化一个网关地址：非法协议、带凭据或无法解析时返回 `null`。
 *
 * 同一份地址只需要解析一次：去重键、展示地址与回环判断都从这里取。
 */
export function parseGatewayUrl(raw: string): ParsedGatewayUrl | null {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    return null;
  }
  const scheme = url.protocol.toLowerCase();
  if (scheme !== "http:" && scheme !== "https:") return null;
  // 带凭据的地址不参与展示与去重：网关地址里不该出现账号密码。
  if (url.username !== "" || url.password !== "") return null;
  const port = url.port === "" || url.port === DEFAULT_PORT[scheme] ? "" : `:${url.port}`;
  return {
    url: `${scheme}//${url.hostname.toLowerCase()}${port}${url.pathname.replace(/\/+$/, "")}`,
    loopback: isLoopbackHost(url.hostname),
  };
}

/** 归一化到 `scheme//host[:port]/path`；非法地址返回 `null`。 */
export function normalizeGatewayUrl(raw: string): string | null {
  return parseGatewayUrl(raw)?.url ?? null;
}

/** 回环网关：`localhost`、`127.x.x.x` 与 `::1`，它们只属于各自那台设备。 */
export function isLoopbackGateway(raw: string): boolean {
  return parseGatewayUrl(raw)?.loopback ?? false;
}

/** 已解析地址的去重键：回环网关按 `nodeId::url` 各算一个，其余按归一化 URL 合并。 */
export function groupKeyOf(parsed: ParsedGatewayUrl, nodeId: string | null): string {
  return parsed.loopback && nodeId !== null ? `${nodeId}::${parsed.url}` : parsed.url;
}

/** 去重键：回环网关按 `nodeId::url` 各算一个，其余按归一化 URL 合并。 */
export function gatewayGroupKey(raw: string, nodeId: string | null): string | null {
  const parsed = parseGatewayUrl(raw);
  return parsed === null ? null : groupKeyOf(parsed, nodeId);
}
