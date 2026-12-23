import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const manifest = JSON.parse(read("package.json")) as {
  version: string;
  private: boolean;
  files: string[];
  dependencies?: object;
  exports: { ".": { types: string; default: string } };
};

describe("the SDK package", () => {
  it("can be imported where there is no browser, as server rendering does", async () => {
    expect(typeof HTMLElement).toBe("undefined");
    const sdk = await import("../src/index.js");
    expect(sdk.signInInline).toBeTypeOf("function");
    expect(sdk.HeadlessAuthLogin).toBeTypeOf("function");
  });

  it("knows its own version", async () => {
    const { SDK_VERSION } = await import("../src/index.js");
    expect(SDK_VERSION).toBe(manifest.version);
  });

  it("ships readable built code with types, needs nothing else, and stays off npmjs.com", () => {
    const { types, default: code } = manifest.exports["."];
    for (const file of [types, code]) {
      expect(existsSync(new URL(`../${file}`, import.meta.url)), file).toBe(true);
      expect(manifest.files.some((dir) => file.startsWith(`./${dir}/`)), file).toBe(true);
    }
    expect(read(code)).toContain("function solvePowChallenge(");
    expect(read(types)).toContain('"headless-auth-login": HeadlessAuthLogin');
    expect(manifest.dependencies).toBeUndefined();
    expect(manifest.private).toBe(true);
  });
});
