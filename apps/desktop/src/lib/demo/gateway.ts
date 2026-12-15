import type { MagpieQuotaData } from "../types";
import { parseAnnotations } from "./annotations";
import { DEMO_ANNOTATIONS_TOML, iso } from "./fixtures";

export function demoGateway(gateway: { url: string; name: string }) {
  const magpie: MagpieQuotaData = {
    gateway: gateway.url,
    gateway_name: gateway.name,
    models: ["gemini-4-carbon", "gpt-5.2-codex"],
    quotas: [
      {
        provider: "google",
        name: "Google AI",
        kind: "quota",
        plan: "pro",
        read_at: iso(-120),
        windows: [
          {
            name: "5h",
            used: 12,
            remaining: 88,
            limit: 100,
            unit: "requests",
            display: "88 / 100",
            resets_at: iso(4200),
            aside: false,
          },
          {
            name: "weekly",
            used: 240,
            remaining: 360,
            limit: 600,
            unit: "requests",
            display: "360 / 600",
            resets_at: iso(2 * 86400),
            aside: true,
          },
        ],
        error: null,
      },
      {
        provider: "openai",
        name: "OpenAI",
        kind: "quota",
        plan: "team",
        read_at: iso(-120),
        windows: [
          {
            name: "5h",
            used: 63,
            remaining: 37,
            limit: 100,
            unit: "requests",
            display: "37 / 100",
            resets_at: iso(3000),
            aside: false,
          },
        ],
        error: null,
      },
    ],
    annotations: parseAnnotations(DEMO_ANNOTATIONS_TOML).annotations,
    error: null,
  };
  // `magpie` 是 `magpie_gateways` 里的第一个，两处指向同一份数据。
  return magpie;
}
