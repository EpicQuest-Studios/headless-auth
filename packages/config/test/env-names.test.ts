import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { checkEnvNames, loadEnv } from "../src/index.js";

const read = (path: string) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");

afterEach(() => vi.unstubAllEnvs());

describe("misspelled environment variables", () => {
  it.each([
    ["REGISTRATON_MODE", "REGISTRATION_MODE"],
    ["REGISTRATION_MDOE", "REGISTRATION_MODE"],
    ["EMAIL_AUTH_ENABLE", "EMAIL_AUTH_ENABLED"],
    ["CONFIG_FLIE", "CONFIG_FILE"],
    ["ALLOWED_ORIGIN", "ALLOWED_ORIGINS"],
    ["LOGLEVEL", "LOG_LEVEL"],
    ["registration_mode", "REGISTRATION_MODE"],
  ])("%s is taken for %s", (name, meant) => {
    expect(checkEnvNames({ [name]: "x" }).misspelled).toEqual([{ name, meant }]);
  });

  it("stops the start, and names the setting but not its value", () => {
    vi.stubEnv("REGISTRATON_MODE", "closed-secret-value");
    expect(() => loadEnv()).toThrow(/REGISTRATON_MODE.*REGISTRATION_MODE/);
    expect(() => loadEnv()).not.toThrow(/closed-secret-value/);
  });

  it("is only worth a warning when the right one is set too", () => {
    const env = { REGISTRATON_MODE: "closed", REGISTRATION_MODE: "closed" };
    expect(checkEnvNames(env)).toEqual({ misspelled: [], unknown: ["REGISTRATON_MODE"] });
    vi.stubEnv("REGISTRATON_MODE", "closed");
    vi.stubEnv("REGISTRATION_MODE", "closed");
    expect(loadEnv().REGISTRATION_MODE).toBe("closed");
  });

  it("does not stop the start when the config file has the right one", () => {
    const dir = mkdtempSync(join(tmpdir(), "env-names-"));
    try {
      writeFileSync(join(dir, "config.yaml"), "auth:\n  registrationMode: closed\n");
      vi.stubEnv("CONFIG_FILE", join(dir, "config.yaml"));
      vi.stubEnv("REGISTRATON_MODE", "open");
      expect(loadEnv().REGISTRATION_MODE).toBe("closed");
    } finally {
      rmSync(dir, { recursive: true });
    }
  });

  it("warns about other names that look like ours", () => {
    expect(checkEnvNames({ PASSWORD_ENABLED: "true", POW_LEVEL: "9" })).toEqual({
      misspelled: [],
      unknown: ["PASSWORD_ENABLED", "POW_LEVEL"],
    });
  });

  it("leaves everything else alone", () => {
    const others = {
      PATH: "/bin", HOME: "/", HOSTNAME: "a", LANG: "C", TERM: "x", TZ: "UTC", APP_NAME: "a", DB_NAME: "a",
      HOST: "a", CLIENT_IP: "a", NODE_VERSION: "26", NODE_OPTIONS: "", NODE_EXTRA_CA_CERTS: "a",
      OTEL_EXPORTER_OTLP_HEADERS: "a", OTEL_METRIC_EXPORT_INTERVAL: "1", KUBERNETES_SERVICE_HOST: "a",
      HEADLESS_AUTH_URL: "a", HEADLESS_AUTH_OPERATOR_TOKEN: "a", HEADLESS_AUTH_CLIENT_SECRET: "a",
      HEADLESS_AUTH_CLIENT_ID: "a", HEADLESS_AUTH_API_URL: "a", HEADLESS_AUTH_ELEMENTS_PATH: "a",
      BUILD_VERSION: "a", TEST_POSTGRES_URL: "a", GITHUB_TOKEN: "a", npm_config_registry: "a",
      // What Kubernetes adds for a service named "email" or "pow".
      EMAIL_SERVICE_HOST: "10.0.0.1", EMAIL_SERVICE_PORT: "80", EMAIL_SERVICE_PORT_HTTP: "80",
      EMAIL_PORT: "tcp://10.0.0.1:80", EMAIL_PORT_80_TCP: "tcp://10.0.0.1:80", POW_PORT_80_TCP_ADDR: "10.0.0.1",
    };
    expect(checkEnvNames(others)).toEqual({ misspelled: [], unknown: [] });
  });

  it("knows every name in our own examples", () => {
    const names = [
      ...read(".env.example").matchAll(/^#? ?([A-Z][A-Z0-9_]+)=/gm),
      ...read("infra/docker/docker-compose.yml").matchAll(/^\s+([A-Z][A-Z0-9_]+):/gm),
      ...read("infra/docker/docker-compose.multipod.yml").matchAll(/^\s+([A-Z][A-Z0-9_]+):/gm),
    ].map((match) => match[1]!);
    expect(names.length).toBeGreaterThan(40);
    expect(checkEnvNames(Object.fromEntries(names.map((name) => [name, "x"])))).toEqual({
      misspelled: [],
      unknown: [],
    });
  });
});
