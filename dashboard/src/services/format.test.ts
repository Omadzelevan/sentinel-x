import { describe, expect, it } from "vitest";
import { humanise, truncateId } from "./format";

describe("dashboard formatting", () => {
  it("humanises snake case labels", () => {
    expect(humanise("invalid_credentials")).toBe("Invalid Credentials");
  });

  it("shortens long identifiers", () => {
    expect(truncateId("12345678-90abcdef", 8)).toBe("12345678…");
  });
});
