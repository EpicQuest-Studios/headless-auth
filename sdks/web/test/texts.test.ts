import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DEFAULT_TEXTS, fillText } from "../src/texts.js";

describe("the login element's texts", () => {
  it("are all documented with their English text", () => {
    const docs = readFileSync(new URL("../../../docs/login-element-texts.md", import.meta.url), "utf8");
    const rows = [...docs.matchAll(/^\| `([^`]+)` \| (.*) \|$/gm)].map((row) => [row[1], row[2]]);
    expect(Object.fromEntries(rows)).toEqual(DEFAULT_TEXTS);
  });

  it("explain every server error the user can do something about", () => {
    // A new code has to be sorted here: give it a text, or say why it needs none.
    const withoutText = {
      "a mistake in the set-up, for the developer": [
        "invalid_client",
        "invalid_redirect_uri",
        "invalid_origin",
        "feature_disabled",
      ],
      "nothing the user can do but try again": [
        "invalid_request",
        "forbidden",
        "pow_required",
        "pow_invalid",
        "server_error",
        "internal",
      ],
      "never sent to the login element": [
        "invalid_grant",
        "not_found",
        "unauthorized",
        "conflict",
        "last_credential",
        "active_key",
        "email_not_verified",
        "email_taken",
        "totp_already_enabled",
        "reauth_required",
        "api_key_limit_reached",
        "group_not_assigned",
        "invalid_audience",
        "invalid_scope",
        "key_in_use",
        "role_not_assigned",
        "service_account",
        "user_suspended",
      ],
    };
    const contracts = readFileSync(
      new URL("../../../packages/contracts/src/index.ts", import.meta.url),
      "utf8",
    );
    const codes = [
      ...contracts.match(/ErrorCodeSchema = z\.enum\(\[([^\]]+)\]/)![1]!.matchAll(/"(\w+)"/g),
    ].map((match) => match[1]!);
    expect(codes.length).toBeGreaterThan(30);
    const silent = codes.filter((code) => !Object.hasOwn(DEFAULT_TEXTS, `error.${code}`));
    expect(silent.sort()).toEqual(Object.values(withoutText).flat().sort());
  });

  it("fill in placeholders once and leave unknown ones alone", () => {
    expect(fillText("{email} – {email}, {other}", { email: "{min}$&@example.com" })).toBe(
      "{min}$&@example.com – {min}$&@example.com, {other}",
    );
    expect(fillText("{toString}", {})).toBe("{toString}");
  });
});
