import { describe, expect, it } from "vitest";
import { healthUrl } from "../src/lib/health-url.js";

describe("healthUrl", () => {
  it("asks the local machine when listening on every address", () => {
    expect(healthUrl({ PORT: 3000 })).toBe("http://127.0.0.1:3000/healthz");
    expect(healthUrl({ PORT: 8080, BIND_HOST: "0.0.0.0" })).toBe("http://127.0.0.1:8080/healthz");
    expect(healthUrl({ PORT: 8080, BIND_HOST: "::" })).toBe("http://[::1]:8080/healthz");
  });

  it("asks the configured address when listening on one", () => {
    expect(healthUrl({ PORT: 3000, BIND_HOST: "10.0.0.5" })).toBe("http://10.0.0.5:3000/healthz");
    expect(healthUrl({ PORT: 3000, BIND_HOST: "fd00::5" })).toBe("http://[fd00::5]:3000/healthz");
  });
});
