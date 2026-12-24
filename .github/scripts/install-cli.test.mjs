import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";

const REPO = "https://github.com/EpicQuest-Studios/headless-auth";
const SCRIPT = new URL("../../apps/cli/install.sh", import.meta.url);

const files = new Map();
let server;
let script;

// A release for every platform the script can pick, with a stand-in for the CLI.
function release(version, says = version) {
  const dir = mkdtempSync(join(tmpdir(), "cli-release-"));
  const binary = join(dir, "headlessauthctl");
  writeFileSync(binary, `#!/bin/sh\necho headlessauthctl ${says}\n`);
  chmodSync(binary, 0o755);
  let sums = "";
  for (const os of ["darwin", "linux"]) {
    for (const arch of ["amd64", "arm64"]) {
      const name = `headlessauthctl_${version}_${os}_${arch}.tar.gz`;
      execFileSync("tar", ["-czf", join(dir, name), "-C", dir, "headlessauthctl"]);
      const bytes = readFileSync(join(dir, name));
      files.set(`/releases/download/v${version}/${name}`, bytes);
      sums += `${createHash("sha256").update(bytes).digest("hex")}  ${name}\n`;
    }
  }
  files.set(`/releases/download/v${version}/SHA256SUMS`, sums);
}

before(async () => {
  release("1.2.0");
  release("1.1.0");
  release("1.3.0");
  const sums = "/releases/download/v1.3.0/SHA256SUMS";
  files.set(sums, files.get(sums).replaceAll(/^[0-9a-f]{64}/gm, "0".repeat(64)));
  release("1.4.0", "something else");
  server = createServer((req, res) => {
    if (req.url === "/releases/latest") {
      res.writeHead(302, { location: `${base()}/releases/tag/v1.2.0` }).end();
    } else if (files.has(req.url)) {
      res.end(files.get(req.url));
    } else {
      res.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const source = readFileSync(SCRIPT, "utf8");
  assert.ok(source.includes(REPO) && source.includes("'=https'"));
  script = source.replaceAll(REPO, base()).replaceAll("'=https'", "'=http'");
});
after(() => server.close());
const base = () => `http://127.0.0.1:${server.address().port}`;

const newHome = () => mkdtempSync(join(tmpdir(), "cli-home-"));

// Runs it the way customers do: piped into sh.
function install(home, env = {}, source = script) {
  return new Promise((resolve) => {
    const child = execFile(
      "sh",
      { env: { HOME: home, PATH: "/usr/bin:/bin:/usr/sbin:/sbin", SHELL: "/bin/zsh", ...env } },
      (error, stdout, stderr) => resolve({ code: error?.code ?? 0, stdout, stderr }),
    );
    child.stdin.end(source);
  });
}
const installed = (home) => execFileSync(join(home, ".local/bin/headlessauthctl"), { encoding: "utf8" });
const read = (...path) => readFileSync(join(...path), "utf8");

describe("install.sh", { concurrency: 4 }, () => {
  test("installs the latest version and puts it on the PATH", async () => {
    const home = newHome();
    const result = await install(home);
    assert.equal(result.code, 0, result.stderr);
    assert.equal(installed(home), "headlessauthctl 1.2.0\n");
    assert.match(result.stdout, /1\.2\.0/);
    const found = execFileSync("sh", ["-c", `. "${home}/.zshrc" && command -v headlessauthctl`], {
      env: { HOME: home, PATH: "/usr/bin:/bin" },
      encoding: "utf8",
    });
    assert.equal(found, `${home}/.local/bin/headlessauthctl\n`);
  });

  test("running it again changes the PATH only once and keeps what was in the file", async () => {
    const home = newHome();
    writeFileSync(join(home, ".zshrc"), "alias a=b"); // no newline at the end
    await install(home);
    const first = read(home, ".zshrc");
    assert.ok(first.startsWith("alias a=b\n"));
    assert.equal((await install(home)).code, 0);
    assert.equal(read(home, ".zshrc"), first);
  });

  test("leaves the shell files alone when the folder is on the PATH, or when told to", async () => {
    const onPath = newHome();
    await install(onPath, { PATH: `${onPath}/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin` });
    assert.equal(installed(onPath), "headlessauthctl 1.2.0\n");
    assert.equal(existsSync(join(onPath, ".zshrc")), false);

    const told = newHome();
    const result = await install(told, { HEADLESS_AUTH_CLI_KEEP_PATH: "1" });
    assert.equal(existsSync(join(told, ".zshrc")), false);
    assert.match(result.stdout, /\.local\/bin/);
  });

  test("bash keeps reading the file it read before", async () => {
    const home = newHome();
    // A new .bash_profile would stop bash from reading .profile.
    writeFileSync(join(home, ".profile"), "export KEEP=1\n");
    writeFileSync(join(home, ".bashrc"), "");
    await install(home, { SHELL: "/bin/bash" });
    assert.equal(existsSync(join(home, ".bash_profile")), false);
    assert.match(read(home, ".profile") + read(home, ".bashrc"), /\.local\/bin/);
  });

  test("fish gets its own syntax", async () => {
    const home = newHome();
    await install(home, { SHELL: "/usr/local/bin/fish" });
    assert.match(read(home, ".config/fish/conf.d/headlessauthctl.fish"), /^fish_add_path .*\.local\/bin/m);
  });

  test("a chosen version and folder, also with a space in it", async () => {
    const home = newHome();
    const dir = join(home, "my tools");
    const result = await install(home, { HEADLESS_AUTH_CLI_VERSION: "1.1.0", HEADLESS_AUTH_CLI_DIR: dir });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(execFileSync(join(dir, "headlessauthctl"), { encoding: "utf8" }), "headlessauthctl 1.1.0\n");
    assert.ok(read(home, ".zshrc").includes(dir));
  });

  test("a damaged, broken or missing download never replaces the installed version", async () => {
    const home = newHome();
    await install(home);
    for (const [version, message] of [
      ["1.3.0", /checksum/],
      ["1.4.0", /does not run/],
      ["9.9.9", /could not download/],
      ["../../x", /not a version/],
    ]) {
      const result = await install(home, { HEADLESS_AUTH_CLI_VERSION: version });
      assert.notEqual(result.code, 0, version);
      assert.match(result.stderr, message);
      assert.equal(installed(home), "headlessauthctl 1.2.0\n");
    }
  });

  test("says so when another headlessauthctl comes first on the PATH", async () => {
    const home = newHome();
    const other = join(home, "other");
    mkdirSync(other);
    writeFileSync(join(other, "headlessauthctl"), "#!/bin/sh\n", { mode: 0o755 });
    const result = await install(home, { PATH: `${other}:/usr/bin:/bin:/usr/sbin:/sbin` });
    assert.equal(result.code, 0);
    assert.ok(result.stderr.includes(join(other, "headlessauthctl")));
  });

  test("a script that was cut off in transit does nothing", async () => {
    const home = newHome();
    await install(home, {}, script.slice(0, script.lastIndexOf("main")));
    assert.equal(existsSync(join(home, ".local")), false);
  });
});
