// Adds one packed version of the SDK to the npm registry on the gh-pages branch:
//   node add-to-registry.mjs <gh-pages checkout> <package.tgz> <site address> [--latest]
// npm needs only two kinds of file for this: one index for each package, and the tarballs.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

const NAME = "@headless-auth/sdk-web";

export function addToRegistry({ pages, tarball, site, latest, now = new Date().toISOString() }) {
  const manifest = JSON.parse(
    execFileSync("tar", ["-xzOf", tarball, "package/package.json"], { encoding: "utf8" }),
  );
  const { version } = manifest;
  if (manifest.name !== NAME) throw new Error(`unexpected package ${manifest.name}`);
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`unexpected version ${version}`);

  const bytes = readFileSync(tarball);
  const integrity = `sha512-${createHash("sha512").update(bytes).digest("base64")}`;
  const indexFile = join(pages, "npm", NAME);
  const index = existsSync(indexFile)
    ? JSON.parse(readFileSync(indexFile, "utf8"))
    : { name: NAME, "dist-tags": {}, versions: {}, time: { created: now } };

  // Lock files hold the checksum, so replacing a version would break every app that uses it.
  const published = index.versions[version];
  if (published?.dist.integrity === integrity) return "unchanged";
  if (published) throw new Error(`${NAME} ${version} is already published with other contents`);

  const file = `npm/tarballs/sdk-web-${version}.tgz`;
  const { private: _private, scripts: _scripts, devDependencies: _dev, ...metadata } = manifest;
  index.versions[version] = {
    ...metadata,
    dist: {
      tarball: `${site}/${file}`,
      integrity,
      shasum: createHash("sha1").update(bytes).digest("hex"),
    },
  };
  if (latest || !index["dist-tags"].latest) index["dist-tags"].latest = version;
  index.time.modified = now;
  index.time[version] = now;

  mkdirSync(join(pages, "npm/tarballs"), { recursive: true });
  mkdirSync(dirname(indexFile), { recursive: true });
  copyFileSync(tarball, join(pages, file));
  // npm asks for @scope%2fname. Kept under both names, so it does not matter
  // whether the host decodes the slash.
  for (const path of [indexFile, join(pages, "npm", NAME.replace("/", "%2f"))]) {
    writeFileSync(path, `${JSON.stringify(index, null, 2)}\n`);
  }
  // Without it GitHub runs the files through Jekyll.
  writeFileSync(join(pages, ".nojekyll"), "");
  return "added";
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [pages, tarball, site, flag] = process.argv.slice(2);
  if (!pages || !tarball || !site) {
    throw new Error("usage: add-to-registry.mjs <gh-pages checkout> <package.tgz> <site address> [--latest]");
  }
  console.log(addToRegistry({ pages, tarball, site, latest: flag === "--latest" }));
}
