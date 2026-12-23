import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DEFAULT_TEXTS, fillText } from "../src/texts.js";

describe("the login element's texts", () => {
  it("are all documented with their English text", () => {
    const docs = readFileSync(new URL("../../../docs/login-element-texts.md", import.meta.url), "utf8");
    const rows = [...docs.matchAll(/^\| `([^`]+)` \| (.*) \|$/gm)].map((row) => [row[1], row[2]]);
    expect(Object.fromEntries(rows)).toEqual(DEFAULT_TEXTS);
  });

  it("fill in placeholders once and leave unknown ones alone", () => {
    expect(fillText("{email} – {email}, {other}", { email: "{min}$&@example.com" })).toBe(
      "{min}$&@example.com – {min}$&@example.com, {other}",
    );
    expect(fillText("{toString}", {})).toBe("{toString}");
  });
});
