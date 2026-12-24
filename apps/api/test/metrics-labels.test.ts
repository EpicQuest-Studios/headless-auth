import { describe, expect, it } from "vitest";
import { createTestHarness, operatorAuth } from "./helpers.js";

describe("metrics labels", () => {
  it("cannot be multiplied by requests to made-up addresses", async () => {
    const h = await createTestHarness();
    const request = (path: string, method = "GET") =>
      h.app.request(`http://test.local${path}`, { method });
    for (let i = 0; i < 40; i++) {
      await request(`/made-up-${i}`);
      await request(`/v1/made-up-${i}`, "POST");
      await request(`/v1/users/made-up-${i}/nothing-${i}`);
      await request(`/v1/roles/made-up-${i}`);
    }
    await request("/healthz");

    const res = await h.app.request("http://test.local/metrics", {
      headers: { authorization: operatorAuth(h) },
    });
    const text = await res.text();
    expect(text).not.toContain("made-up");
    expect(text).toContain('headless_auth_http_requests_total{method="GET",route="/healthz",status="200"}');
    expect(text).toMatch(/requests_total\{method="GET",route="unmatched",status="404"\} \d\d/);
    await h.db.close();
  });

  it("still names the route when a request is refused before it gets there", async () => {
    const h = await createTestHarness();
    const res = await h.app.request("http://test.local/v1/token", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": "99999999" },
      body: "x".repeat(2_000_000),
    });
    expect(res.status).toBe(413);
    const metrics = await h.app.request("http://test.local/metrics", {
      headers: { authorization: operatorAuth(h) },
    });
    expect(await metrics.text()).toContain('{method="POST",route="/v1/token",status="413"}');
    await h.db.close();
  });
});
