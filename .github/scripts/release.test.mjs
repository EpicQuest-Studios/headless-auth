import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { addToRegistry } from "./add-to-registry.mjs";
import { releaseNotes } from "./release-notes.mjs";

const NAME = "@headless-auth/sdk-web";
const SITE = "https://example.github.io/headless-auth";

function pack(version, body = "export {};", name = NAME) {
  const dir = mkdtempSync(join(tmpdir(), "sdk-"));
  mkdirSync(join(dir, "package"));
  writeFileSync(join(dir, "package/index.js"), body);
  writeFileSync(join(dir, "package/package.json"), JSON.stringify({ name, version, private: true }));
  const tarball = join(dir, "sdk.tgz");
  execFileSync("tar", ["-czf", tarball, "-C", dir, "package"]);
  return tarball;
}
const site = () => mkdtempSync(join(tmpdir(), "pages-"));
const add = (pages, tarball, latest = true) =>
  addToRegistry({ pages, tarball, site: SITE, latest, now: "2026-01-02T03:04:05.000Z" });
const index = (pages) => JSON.parse(readFileSync(join(pages, "npm", NAME), "utf8"));

test("the first version creates the registry", () => {
  const pages = site();
  const tarball = pack("1.0.0");
  assert.equal(add(pages, tarball), "added");
  const { name, versions, time, "dist-tags": tags } = index(pages);
  assert.deepEqual([name, tags, time["1.0.0"]], [NAME, { latest: "1.0.0" }, "2026-01-02T03:04:05.000Z"]);
  const { dist, private: hidden } = versions["1.0.0"];
  assert.equal(hidden, undefined);
  assert.equal(dist.tarball, `${SITE}/npm/tarballs/sdk-web-1.0.0.tgz`);
  const bytes = readFileSync(join(pages, "npm/tarballs/sdk-web-1.0.0.tgz"));
  assert.deepEqual(bytes, readFileSync(tarball));
  assert.equal(dist.integrity, `sha512-${createHash("sha512").update(bytes).digest("base64")}`);
  // npm asks for the name with an escaped slash; GitHub Pages must not run Jekyll.
  assert.deepEqual(
    readFileSync(join(pages, "npm", NAME.replace("/", "%2f"))),
    readFileSync(join(pages, "npm", NAME)),
  );
  assert.equal(readFileSync(join(pages, ".nojekyll"), "utf8"), "");
});

test("later versions join the earlier ones, and latest moves only when asked", () => {
  const pages = site();
  add(pages, pack("1.0.0"));
  add(pages, pack("1.1.0"));
  add(pages, pack("1.0.1"), false);
  assert.deepEqual(Object.keys(index(pages).versions), ["1.0.0", "1.1.0", "1.0.1"]);
  assert.deepEqual(index(pages)["dist-tags"], { latest: "1.1.0" });
});

test("a published version is never replaced, but the same release can run again", () => {
  const pages = site();
  const tarball = pack("1.0.0");
  add(pages, tarball);
  const before = readFileSync(join(pages, "npm", NAME), "utf8");
  assert.equal(add(pages, tarball), "unchanged");
  assert.throws(() => add(pages, pack("1.0.0", "export const other = 1;")), /1\.0\.0 is already published/);
  assert.equal(readFileSync(join(pages, "npm", NAME), "utf8"), before);
});

test("refuses a package or version that could write somewhere else", () => {
  assert.throws(() => add(site(), pack("1.0.0", "", "@other/sdk")), /unexpected package/);
  assert.throws(() => add(site(), pack("../../1.0.0")), /unexpected version/);
});

const CHANGELOG = `# Changelog

## Versions

- [1.1.0](#110--2026-01-02)

## 1.1.0 — 2026-01-02

See [the image](README.md#run), [texts](docs/texts.md), [above](#110--2026-01-02) and [NIST](https://nist.gov).

### Fixes

- One.

## 1.0.0 — 2026-01-01

- Old.
`;

test("release notes are that version's section, with links that work on GitHub", () => {
  const notes = releaseNotes(CHANGELOG, "1.1.0", "https://github.com/o/r");
  assert.equal(
    notes,
    `See [the image](https://github.com/o/r/blob/v1.1.0/README.md#run), [texts](https://github.com/o/r/blob/v1.1.0/docs/texts.md), [above](https://github.com/o/r/blob/v1.1.0/CHANGELOG.md#110--2026-01-02) and [NIST](https://nist.gov).

### Fixes

- One.
`,
  );
  assert.equal(releaseNotes(CHANGELOG, "1.0.0", "https://github.com/o/r"), "- Old.\n");
});

test("a version without notes, or not dated yet, is not released", () => {
  assert.throws(() => releaseNotes(CHANGELOG, "1.2.0", ""), /no section/);
  assert.throws(() => releaseNotes("## 1.2.0 — unreleased\n\n- New.\n", "1.2.0", ""), /no date/);
});
