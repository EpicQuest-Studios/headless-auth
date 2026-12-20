import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AggregationTemporality,
  InMemoryMetricExporter,
  PeriodicExportingMetricReader,
} from "@opentelemetry/sdk-metrics";
import { createEmailProvider } from "../src/lib/email.js";
import {
  initOtelMetrics,
  isOtelMetricsEnabled,
  parseOtelResourceAttributes,
  resolveOtlpMetricsUrl,
  shutdownOtelMetrics,
} from "../src/lib/otel.js";
import { createTestHarness } from "./helpers.js";

describe("OpenTelemetry metrics", () => {
  afterEach(async () => {
    vi.restoreAllMocks();
    await shutdownOtelMetrics();
  });

  it("enables OTLP export only when HEADLESS_AUTH_OTEL=enabled outside test/disabled mode", () => {
    expect(isOtelMetricsEnabled({ NODE_ENV: "production" })).toBe(false);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "production",
        OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector:4318",
      }),
    ).toBe(false);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "production",
        HEADLESS_AUTH_OTEL: "disabled",
        OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector:4318",
      }),
    ).toBe(false);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "production",
        HEADLESS_AUTH_OTEL: "enabled",
      }),
    ).toBe(true);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "production",
        HEADLESS_AUTH_OTEL: "ENABLED",
        OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector:4318",
      }),
    ).toBe(true);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "production",
        HEADLESS_AUTH_OTEL: "enabled",
        OTEL_SDK_DISABLED: "true",
      }),
    ).toBe(false);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "test",
        HEADLESS_AUTH_OTEL: "enabled",
      }),
    ).toBe(false);
  });

  it("normalizes OTLP metrics endpoint URLs and parses resource attributes", () => {
    expect(resolveOtlpMetricsUrl(undefined)).toBeUndefined();
    expect(resolveOtlpMetricsUrl("  ")).toBeUndefined();
    expect(resolveOtlpMetricsUrl("http://collector:4318")).toBe(
      "http://collector:4318/v1/metrics",
    );
    expect(resolveOtlpMetricsUrl("http://collector:4318/")).toBe(
      "http://collector:4318/v1/metrics",
    );
    expect(resolveOtlpMetricsUrl("http://collector:4318/v1/metrics")).toBe(
      "http://collector:4318/v1/metrics",
    );

    expect(
      parseOtelResourceAttributes("deployment.environment=production, service.namespace = auth ,invalid,"),
    ).toEqual({
      "deployment.environment": "production",
      "service.namespace": "auth",
    });
  });

  it("applies OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES from options.env", async () => {
    const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
    const reader = new PeriodicExportingMetricReader({
      exporter,
      exportIntervalMillis: 60_000,
    });

    try {
      const otel = await initOtelMetrics({
        metricReader: reader,
        env: {
          NODE_ENV: "production",
          OTEL_SERVICE_NAME: "acme-auth",
          OTEL_RESOURCE_ATTRIBUTES: "deployment.environment=production,service.namespace=auth",
        },
      });
      await otel.forceFlush();

      const metrics = exporter.getMetrics();
      expect(metrics.length).toBeGreaterThan(0);
      const attrs = metrics[0]?.resource.attributes;
      expect(attrs?.["service.name"]).toBe("acme-auth");
      expect(attrs?.["deployment.environment"]).toBe("production");
      expect(attrs?.["service.namespace"]).toBe("auth");
    } finally {
      await shutdownOtelMetrics();
    }
  });

  it("records http server, http client, runtime, and db metrics", async () => {
    const h = await createTestHarness();
    const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
    const reader = new PeriodicExportingMetricReader({
      exporter,
      exportIntervalMillis: 60_000,
    });

    try {
      const otel = await initOtelMetrics({
        db: h.db,
        isDraining: () => false,
        metricReader: reader,
      });
      expect(otel.enabled).toBe(true);

      const res = await h.app.request("http://test.local/healthz");
      expect(res.status).toBe(200);

      vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
        new Response(null, { status: 202 }),
      );
      const email = createEmailProvider({
        ...h.env,
        EMAIL_PROVIDER: "webhook",
        EMAIL_WEBHOOK_URL: "https://mailer.internal/hooks/headless-auth",
        EMAIL_WEBHOOK_SECRET: "email-webhook-secret-0123456789",
      });
      await email.send({
        id: "0198f3a2-0000-7000-8000-000000000001",
        kind: "email_login",
        to: "user@example.com",
        subject: "Code",
        text: "123456",
        html: "<p>123456</p>",
        code: "123456",
        expiresAt: Date.now() + 60_000,
      });

      await otel.forceFlush();

      const metrics = exporter
        .getMetrics()
        .flatMap((rm) => rm.scopeMetrics.flatMap((sm) => sm.metrics));
      const byName = new Map(metrics.map((m) => [m.descriptor.name, m]));

      const serverDuration = byName.get("http.server.request.duration");
      expect(serverDuration).toBeDefined();
      expect(
        serverDuration?.dataPoints.some(
          (dp) =>
            dp.attributes["http.request.method"] === "GET" &&
            dp.attributes["http.route"] === "/healthz" &&
            dp.attributes["http.response.status_code"] === 200,
        ),
      ).toBe(true);

      const clientDuration = byName.get("http.client.request.duration");
      expect(clientDuration).toBeDefined();
      expect(
        clientDuration?.dataPoints.some(
          (dp) =>
            dp.attributes["http.request.method"] === "POST" &&
            dp.attributes["server.address"] === "mailer.internal" &&
            dp.attributes["http.route"] === "/hooks/headless-auth" &&
            dp.attributes["http.response.status_code"] === 202,
        ),
      ).toBe(true);

      expect(byName.get("v8js.memory.heap.used")?.dataPoints.length).toBeGreaterThan(0);
      expect(byName.get("v8js.memory.heap.limit")?.dataPoints.length).toBeGreaterThan(0);
      expect(byName.get("nodejs.eventloop.delay.mean")?.dataPoints.length).toBeGreaterThan(0);
      expect(byName.get("nodejs.eventloop.delay.p99")?.dataPoints.length).toBeGreaterThan(0);
      expect(byName.get("headless_auth.db.up")?.dataPoints[0]?.value).toBe(1);
      expect(byName.get("headless_auth.draining")?.dataPoints[0]?.value).toBe(0);
    } finally {
      await shutdownOtelMetrics();
      await h.db.close();
    }
  });
});
