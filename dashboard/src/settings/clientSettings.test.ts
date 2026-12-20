import { beforeEach, describe, expect, it } from "vitest";
import {
  applyPreference,
  getClientPreferences,
  resetPreferences,
  setPreferencesFromValues,
} from "./clientSettings";

describe("client dashboard preferences", () => {
  beforeEach(() => {
    resetPreferences();
  });

  it("normalises refresh interval, trims agent id and clamps refresh bounds", () => {
    setPreferencesFromValues({
      "dashboard.refresh_ms": 4999.9,
      "dashboard.default_agent": "  agent-123  ",
    });
    expect(getClientPreferences()).toEqual({ refreshMs: 4999, defaultAgentId: "agent-123" });

    applyPreference("dashboard.refresh_ms", 500);
    expect(getClientPreferences().refreshMs).toBeNull();

    applyPreference("dashboard.refresh_ms", 120000);
    expect(getClientPreferences().refreshMs).toBeNull();

    applyPreference("dashboard.refresh_ms", 5000);
    expect(getClientPreferences().refreshMs).toBe(5000);
  });

  it("rejects non-string agent ids and ignores unrelated keys", () => {
    applyPreference("dashboard.default_agent", 12);
    expect(getClientPreferences().defaultAgentId).toBeNull();

    applyPreference("dashboard.default_agent", "   ");
    expect(getClientPreferences().defaultAgentId).toBeNull();

    applyPreference("security.require_consent", true);
    expect(getClientPreferences()).toEqual({ refreshMs: null, defaultAgentId: null });
  });

  it("resets preferences to empty defaults", () => {
    setPreferencesFromValues({
      "dashboard.refresh_ms": 2500,
      "dashboard.default_agent": "agent-1",
    });
    resetPreferences();
    expect(getClientPreferences()).toEqual({ refreshMs: null, defaultAgentId: null });
  });
});
