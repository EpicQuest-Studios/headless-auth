import type { MiddlewareHandler } from "hono";
import { routePath } from "hono/route";
import { pendingEmailOutboxStats, tableCounts, type Db, type TableCounts } from "@headless-auth/db";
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

function normalizeRoute(path: string): string {
  return path
    .split("/")
    .map((part) => {
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(part)) {
        return ":id";
      }
      if (part.length > 20 && /^[A-Za-z0-9_-]+$/.test(part)) return ":param";
      return part;
    })
    .slice(0, 5)
    .join("/");
}

export function metricsMiddleware(): MiddlewareHandler {
  return async (c, next) => {
    const start = performance.now();
    await next();
    const durationS = (performance.now() - start) / 1000;
    const matched = routePath(c);
    const route =
      matched && matched !== "/*" && matched !== "*" ? matched : normalizeRoute(c.req.path);
    const key = `${c.req.method}|${route}|${c.res.status}`;
    requestCounts.set(key, (requestCounts.get(key) ?? 0) + 1);
    const durKey = `${c.req.method}|${route}`;
    requestDurationSum.set(durKey, (requestDurationSum.get(durKey) ?? 0) + durationS);
    requestDurationCount.set(durKey, (requestDurationCount.get(durKey) ?? 0) + 1);
    recordHttpServerRequest({
      method: c.req.method,
      route: matched === "/*" ? "/*" : route,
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
      `headless_auth_email_submissions_total{kind="${c.kind}",provider="${c.provider}",result="${c.result}"} ${c.count}`,
    );
  }
  if (deps.emailOutbox?.enabled) {
    try {
      const stats = await pendingEmailOutboxStats(deps.db);
      lines.push(
        "# HELP headless_auth_email_outbox_pending Auth email waiting to be sent, across all replicas. Take the max, not the sum.",
      );
      lines.push("# TYPE headless_auth_email_outbox_pending gauge");
      lines.push(`headless_auth_email_outbox_pending ${stats.pending}`);
      lines.push(
        "# HELP headless_auth_email_outbox_oldest_age_seconds Age of the oldest waiting auth email, across all replicas. Take the max.",
      );
      lines.push("# TYPE headless_auth_email_outbox_oldest_age_seconds gauge");
      lines.push(`headless_auth_email_outbox_oldest_age_seconds ${stats.oldestAgeSeconds}`);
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
