import type { Context, MiddlewareHandler } from "hono";
import { matchedRoutes } from "hono/route";
import { failedWebhookCount, pendingOutboxStats, tableCounts, type Db, type TableCounts } from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { recordHttpServerRequest } from "./otel.js";

const requestCounts = new Map<string, number>();
const requestDurationSum = new Map<string, number>();
const requestDurationCount = new Map<string, number>();
const countsCache = new WeakMap<Db, { counts: TableCounts; at: number }>();
const COUNTS_CACHE_TTL_MS = 5_000;

async function cachedTableCounts(db: Db): Promise<TableCounts> {
  const now = Date.now();
  const cached = countsCache.get(db);
  if (cached && now - cached.at < COUNTS_CACHE_TTL_MS) {
    return cached.counts;
  }
  const counts = await tableCounts(db, now);
  countsCache.set(db, { counts, at: now });
  return counts;
}

const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);

/**
 * The pattern of the route a request was meant for, also when a middleware refused it.
 * Never a part of the address itself: anyone could add as many label values as they like.
 */
function routeLabel(c: Context): string {
  return matchedRoutes(c).findLast(({ path }) => !path.endsWith("*"))?.path ?? "unmatched";
}

export function metricsMiddleware(): MiddlewareHandler {
  return async (c, next) => {
    const start = performance.now();
    await next();
    const durationS = (performance.now() - start) / 1000;
    const route = routeLabel(c);
    const method = METHODS.has(c.req.method) ? c.req.method : "OTHER";
    const key = `${method}|${route}|${c.res.status}`;
    requestCounts.set(key, (requestCounts.get(key) ?? 0) + 1);
    const durKey = `${method}|${route}`;
    requestDurationSum.set(durKey, (requestDurationSum.get(durKey) ?? 0) + durationS);
    requestDurationCount.set(durKey, (requestDurationCount.get(durKey) ?? 0) + 1);
    recordHttpServerRequest({
      method,
      route,
      status: c.res.status,
      durationSeconds: durationS,
    });
  };
}

export async function renderPrometheusMetrics(deps: AppDeps): Promise<string> {
  const lines: string[] = [];
  lines.push("# HELP headless_auth_http_requests_total Total HTTP requests handled by the API.");
  lines.push("# TYPE headless_auth_http_requests_total counter");
  for (const [key, count] of requestCounts.entries()) {
    const [method, route, status] = key.split("|");
    lines.push(
      `headless_auth_http_requests_total{method="${method}",route="${route}",status="${status}"} ${count}`,
    );
  }

  lines.push("# HELP headless_auth_http_request_duration_seconds_sum Total HTTP request duration in seconds.");
  lines.push("# TYPE headless_auth_http_request_duration_seconds_sum counter");
  for (const [key, sum] of requestDurationSum.entries()) {
    const [method, route] = key.split("|");
    lines.push(
      `headless_auth_http_request_duration_seconds_sum{method="${method}",route="${route}"} ${sum.toFixed(6)}`,
    );
  }

  lines.push("# HELP headless_auth_http_request_duration_seconds_count Total HTTP request duration observations.");
  lines.push("# TYPE headless_auth_http_request_duration_seconds_count counter");
  for (const [key, count] of requestDurationCount.entries()) {
    const [method, route] = key.split("|");
    lines.push(
      `headless_auth_http_request_duration_seconds_count{method="${method}",route="${route}"} ${count}`,
    );
  }

  let dbUp = 0;
  try {
    const counts = await cachedTableCounts(deps.db);
    dbUp = 1;
    for (const [name, value] of Object.entries(counts)) {
      lines.push(`# HELP headless_auth_${name}_total Current database count of ${name}.`);
      lines.push(`# TYPE headless_auth_${name}_total gauge`);
      lines.push(`headless_auth_${name}_total ${value}`);
    }
  } catch {
    dbUp = 0;
  }

  lines.push(
    "# HELP headless_auth_email_submissions_total Auth email hand-offs to the provider by this process. Sum across replicas.",
  );
  lines.push("# TYPE headless_auth_email_submissions_total counter");
  for (const c of deps.emailOutbox?.counters() ?? []) {
    lines.push(
      `headless_auth_email_submissions_total{kind="${c.kind}",provider="${deps.emailOutbox!.provider}",result="${c.result}"} ${c.count}`,
    );
  }
  lines.push(
    "# HELP headless_auth_event_webhook_submissions_total Security events posted to EVENT_WEBHOOK_URL by this process. Sum across replicas.",
  );
  lines.push("# TYPE headless_auth_event_webhook_submissions_total counter");
  for (const c of deps.eventOutbox?.counters() ?? []) {
    lines.push(
      `headless_auth_event_webhook_submissions_total{type="${c.kind}",result="${c.result}"} ${c.count}`,
    );
  }
  for (const { outbox, table, what } of [
    { outbox: deps.emailOutbox, table: "email_outbox", what: "auth email" },
    { outbox: deps.eventOutbox, table: "webhook_outbox", what: "security events" },
  ] as const) {
    if (!outbox?.enabled) continue;
    try {
      const stats = await pendingOutboxStats(deps.db, table);
      for (const [name, help, value] of [
        ["pending", `Waiting ${what}, across all replicas. Take the max, not the sum.`, stats.pending],
        [
          "oldest_age_seconds",
          `Age of the oldest waiting ${what}, across all replicas. Take the max.`,
          stats.oldestAgeSeconds,
        ],
        ...(table === "webhook_outbox"
          ? [
              [
                "failed",
                "Security events given up on and kept for a resend, across all replicas. Take the max.",
                await failedWebhookCount(deps.db),
              ] as const,
            ]
          : []),
      ] as const) {
        lines.push(`# HELP headless_auth_${table}_${name} ${help}`);
        lines.push(`# TYPE headless_auth_${table}_${name} gauge`);
        lines.push(`headless_auth_${table}_${name} ${value}`);
      }
    } catch {
      // The database being down is already reported by headless_auth_db_up.
    }
  }

  lines.push("# HELP headless_auth_db_up Whether the configured database is readable (1 = up, 0 = down).");
  lines.push("# TYPE headless_auth_db_up gauge");
  lines.push(`headless_auth_db_up ${dbUp}`);
  lines.push("# HELP headless_auth_draining Whether the API process is draining for graceful shutdown.");
  lines.push("# TYPE headless_auth_draining gauge");
  lines.push(`headless_auth_draining ${deps.isDraining?.() ? 1 : 0}`);
  return `${lines.join("\n")}\n`;
}
