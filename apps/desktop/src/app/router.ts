// 全站路由：只有总览、单设备工作台、设备与设置三个页面。
//
// 唯一状态源是 `location.hash`：写哈希即导航，浏览器前进后退天然可用，
// 刷新页面后仍停在同一台设备上。

import { useCallback, useEffect, useState } from "react";

import type { AppRoute } from "../sidebar";

export const DEFAULT_ROUTE: AppRoute = { page: "overview" };

/** `#/device/<id>` → `{ page: "device", nodeId }`；认不出的哈希一律回到总览。 */
export function parseRoute(hash: string): AppRoute {
  const [head = "", raw = ""] = hash.replace(/^#\/?/u, "").split("/");
  if (head === "settings") {
    return { page: "settings" };
  }
  if (head === "device" && raw !== "") {
    try {
      return { page: "device", nodeId: decodeURIComponent(raw) };
    } catch {
      return { page: "device", nodeId: raw };
    }
  }
  return DEFAULT_ROUTE;
}

export function routeHash(route: AppRoute): string {
  if (route.page === "settings") {
    return "#/settings";
  }
  if (route.page === "device") {
    return `#/device/${encodeURIComponent(route.nodeId)}`;
  }
  return "#/overview";
}

export interface Router {
  route: AppRoute;
  navigate: (route: AppRoute) => void;
}

export function useAppRoute(): Router {
  const [route, setRoute] = useState<AppRoute>(() =>
    parseRoute(typeof window === "undefined" ? "" : window.location.hash),
  );

  useEffect(() => {
    const sync = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);

  const navigate = useCallback((next: AppRoute) => {
    window.location.hash = routeHash(next);
  }, []);

  return { route, navigate };
}
