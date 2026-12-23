// Prints one version's section of CHANGELOG.md, for the GitHub release:
//   node release-notes.mjs <version> <repository address>
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export function releaseNotes(changelog, version, repository) {
  const lines = changelog.split("\n");
  const start = lines.findIndex((line) => line.startsWith(`## ${version} `));
  if (start < 0) throw new Error(`CHANGELOG.md has no section for ${version}`);
  if (!/ \d{4}-\d{2}-\d{2}$/.test(lines[start])) {
    throw new Error(`the ${version} section of CHANGELOG.md has no date`);
  }
  const end = lines.findIndex((line, i) => i > start && line.startsWith("## "));
  const section = lines.slice(start + 1, end < 0 ? undefined : end).join("\n");
  // Links in the file are relative to it, which a release page is not.
  const base = `${repository}/blob/v${version}`;
  return `${section
    .replaceAll("](#", `](${base}/CHANGELOG.md#`)
    .replace(/\]\((?!https?:)/g, `](${base}/`)
    .trim()}\n`;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [version, repository] = process.argv.slice(2);
  process.stdout.write(releaseNotes(readFileSync("CHANGELOG.md", "utf8"), version, repository));
}
