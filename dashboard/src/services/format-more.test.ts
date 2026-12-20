import { describe, expect, it } from "vitest";
import {
  base64ToUtf8,
  formatBps,
  formatBytes,
  formatPercent,
  formatUptime,
  relativeTime,
  roleAtLeast,
  severityRank,
  utf8ToBase64,
} from "./format";

describe("dashboard formatting helpers", () => {
  it("formats bytes, rates, percentages and invalid values", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1536)).toBe("1.5 KiB");
    expect(formatBytes(undefined)).toBe("—");
    expect(formatBps(2048)).toBe("2.0 KiB/s");
    expect(formatPercent(42.345)).toBe("42.3%");
    expect(formatPercent(null)).toBe("—");
  });

  it("formats uptime and relative times", () => {
    expect(formatUptime(90061)).toBe("1d 1h 1m");
    expect(formatUptime(42)).toBe("42s");
    expect(formatUptime(-1)).toBe("—");
    const now = Date.parse("2026-12-20T12:00:00Z");
    expect(relativeTime("2026-12-20T11:59:30Z", now)).toBe("30s ago");
    expect(relativeTime("2026-12-20T11:55:00Z", now)).toBe("5m ago");
    expect(relativeTime("invalid", now)).toBe("never");
  });

  it("round-trips UTF-8 text through base64", () => {
    const text = "SENTINEL X — ქართული ტექსტი";
    expect(base64ToUtf8(utf8ToBase64(text))).toBe(text);
  });

  it("enforces role ordering and severity ranking", () => {
    expect(roleAtLeast("admin", "operator")).toBe(true);
    expect(roleAtLeast("operator", "admin")).toBe(false);
    expect(roleAtLeast("viewer", "operator")).toBe(false);
    expect(severityRank("critical")).toBeGreaterThan(severityRank("medium"));
    expect(severityRank("unknown")).toBe(0);
  });
});
