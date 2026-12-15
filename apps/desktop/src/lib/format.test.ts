import { describe, expect, it } from "vitest";

import {
  chromeDirName,
  formatClockTime,
  formatLocalTime,
  formatMagpieWindowValue,
  formatNodeEndpoint,
  formatPercent,
  isStaleTimestamp,
} from "./format";
import type { MagpieWindow } from "./types";

const magpieWindow = (overrides: Partial<MagpieWindow> = {}): MagpieWindow => ({
  name: "5h",
  used: 12,
  remaining: 88,
  limit: 100,
  unit: "requests",
  display: "88 / 100",
  resets_at: null,
  aside: false,
  ...overrides,
});

describe("formatPercent", () => {
  it("rounds to whole percentages by default", () => {
    expect(formatPercent(82.4)).toBe("82%");
    expect(formatPercent(82.5)).toBe("83%");
    expect(formatPercent(0)).toBe("0%");
    expect(formatPercent(100)).toBe("100%");
  });

  it("clamps out-of-range values and honours fraction digits", () => {
    expect(formatPercent(-4)).toBe("0%");
    expect(formatPercent(140)).toBe("100%");
    expect(formatPercent(64.15, 1)).toBe("64.2%");
    expect(formatPercent(64.15, 5)).toBe("64.15%");
  });

  it("returns a placeholder for missing values", () => {
    expect(formatPercent(null)).toBe("—");
    expect(formatPercent(undefined)).toBe("—");
    expect(formatPercent(Number.POSITIVE_INFINITY)).toBe("—");
  });
});

describe("formatClockTime / formatLocalTime", () => {
  // 用本地时间构造，断言结果不随运行机器的时区变化。
  const local = new Date(2026, 11, 10, 14, 5, 30);
  const iso = local.toISOString();

  it("renders HH:mm and MM-dd HH:mm in local time", () => {
    expect(formatClockTime(iso)).toBe("14:05");
    expect(formatLocalTime(iso)).toBe("12-10 14:05");
  });

  it("pads midnight and single-digit months", () => {
    const newYear = new Date(2027, 0, 2, 0, 7).toISOString();
    expect(formatClockTime(newYear)).toBe("00:07");
    expect(formatLocalTime(newYear)).toBe("01-02 00:07");
  });

  it("returns a placeholder for missing or unparsable timestamps", () => {
    for (const value of [null, undefined, "", "   ", "not a timestamp"]) {
      expect(formatClockTime(value)).toBe("—");
      expect(formatLocalTime(value)).toBe("—");
    }
  });
});

describe("isStaleTimestamp", () => {
  const now = new Date("2026-12-10T12:00:00Z");
  const ago = (hours: number): string =>
    new Date(now.getTime() - hours * 3_600_000).toISOString();

  it("flags snapshots older than the 24 hour threshold", () => {
    expect(isStaleTimestamp(ago(23.9), now)).toBe(false);
    expect(isStaleTimestamp(ago(24.1), now)).toBe(true);
    expect(isStaleTimestamp(ago(72), now)).toBe(true);
  });

  it("honours a custom threshold", () => {
    expect(isStaleTimestamp(ago(2), now, 1)).toBe(true);
    expect(isStaleTimestamp(ago(2), now, 48)).toBe(false);
  });

  it("treats missing, invalid and future timestamps as fresh", () => {
    expect(isStaleTimestamp(null, now)).toBe(false);
    expect(isStaleTimestamp(undefined, now)).toBe(false);
    expect(isStaleTimestamp("", now)).toBe(false);
    expect(isStaleTimestamp("not a timestamp", now)).toBe(false);
    expect(isStaleTimestamp(ago(-5), now)).toBe(false);
  });
});

describe("chromeDirName", () => {
  it("takes the last non-empty segment for both separator styles", () => {
    expect(chromeDirName("C:\\Users\\example\\AppData\\Local\\Chrome\\User Data\\Profile 1")).toBe(
      "Profile 1",
    );
    expect(chromeDirName("/home/example/.config/google-chrome/Profile 2")).toBe("Profile 2");
    expect(chromeDirName("C:/mixed\\separators/Default")).toBe("Default");
  });

  it("ignores trailing separators and empty input", () => {
    expect(chromeDirName("C:\\Users\\example\\Profile 1\\")).toBe("Profile 1");
    expect(chromeDirName("C:\\Users\\example//")).toBe("example");
    expect(chromeDirName("")).toBe("");
    expect(chromeDirName("/")).toBe("");
  });
});

describe("formatMagpieWindowValue", () => {
  it("prefers the display string the backend computed", () => {
    expect(formatMagpieWindowValue(magpieWindow())).toBe("88 / 100");
    expect(formatMagpieWindowValue(magpieWindow({ display: "  3.2M tokens " }))).toBe("3.2M tokens");
  });

  it("falls back to remaining / limit with the unit", () => {
    expect(formatMagpieWindowValue(magpieWindow({ display: "", remaining: 40, limit: 600 }))).toBe(
      "40 / 600 requests",
    );
    expect(
      formatMagpieWindowValue(magpieWindow({ display: "  ", remaining: 0, limit: 5, unit: " " })),
    ).toBe("0 / 5");
  });

  it("returns a placeholder when the numbers are missing", () => {
    expect(formatMagpieWindowValue(magpieWindow({ display: "", remaining: null }))).toBe("—");
    expect(formatMagpieWindowValue(magpieWindow({ display: "", limit: null }))).toBe("—");
  });
});

describe("formatNodeEndpoint", () => {
  it("renders each target kind without credentials", () => {
    expect(formatNodeEndpoint({ kind: "local" })).toBe("本机");
    expect(formatNodeEndpoint({ kind: "ssh", host: "office-linux" })).toBe("office-linux");
    expect(formatNodeEndpoint({ kind: "ssh", host: "office-linux", user: "example" })).toBe(
      "example@office-linux",
    );
    expect(formatNodeEndpoint({ kind: "wsl", distribution: "Ubuntu" })).toBe("wsl://Ubuntu");
    expect(formatNodeEndpoint({ kind: "wsl", distribution: "Ubuntu", user: "example" })).toBe(
      "wsl://example@Ubuntu",
    );
  });
});
