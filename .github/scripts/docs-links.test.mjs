import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url));
const git = (...args) => execFileSync("git", args, { cwd: root, encoding: "utf8" }).split("\n").filter(Boolean);
const pages = git("ls-files", "--cached", "--others", "--exclude-standard", "*.md")
  .filter((file) => !file.startsWith(".") && existsSync(join(root, file)));
const withoutCode = (text) => text.replace(/^( *)(```|~~~)[\s\S]*?^\1\2/gm, "");

// The names GitHub gives to headings.
function anchors(file) {
  const seen = new Map();
  const found = new Set();
  const text = withoutCode(readFileSync(file, "utf8"));
  for (const [, heading] of text.matchAll(/^#{1,6} +(.+?) *#*$/gm)) {
    const slug = heading
      .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
      .toLowerCase()
      .replace(/[^\p{L}\p{N}\p{M}_ -]/gu, "")
      .replaceAll(" ", "-");
    const count = seen.get(slug) ?? 0;
    seen.set(slug, count + 1);
    found.add(count ? `${slug}-${count}` : slug);
  }
  for (const [, id] of text.matchAll(/<a (?:id|name)="([^"]+)"/g)) found.add(id);
  return found;
}

test("every link between the documentation pages leads somewhere", () => {
  assert.ok(pages.includes("README.md"));
  const broken = [];
  for (const page of pages) {
    const text = withoutCode(readFileSync(join(root, page), "utf8")).replace(/`[^`\n]*`(?!\])/g, "");
    for (const [, link] of text.matchAll(/\]\(([^)\s]+)\)/g)) {
      if (/^[a-z]+:/i.test(link)) continue;
      const [path, anchor] = link.split("#");
      const target = path ? join(root, dirname(page), path) : join(root, page);
      const missing =
        !existsSync(target) ||
        (anchor && statSync(target).isFile() && target.endsWith(".md") && !anchors(target).has(anchor));
      if (missing) broken.push(`${page}: ${link} (${relative(root, target)})`);
    }
  }
  assert.deepEqual(broken, []);
});
