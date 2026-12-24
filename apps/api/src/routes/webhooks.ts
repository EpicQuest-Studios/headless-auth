import { queryFailedWebhooks, withTx, type FailedWebhookRow } from "@headless-auth/db";
import { Hono, type Context } from "hono";
import { z } from "zod";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import { cursorQueryParam, limitQueryParam, orderQueryParam } from "../lib/list-query.js";
import { authenticateOperator } from "../lib/operator-auth.js";

const err = (code: string, message: string) => ({
  error: { code, message },
  error_description: message,
});

const FailedWebhooksQuerySchema = z.object({
  limit: limitQueryParam,
  cursor: cursorQueryParam,
  order: orderQueryParam,
});

/** The event as the receiver would get it, plus how its delivery went. */
function failedEvent(row: FailedWebhookRow) {
  return {
    ...(JSON.parse(row.payload) as Record<string, unknown>),
    attempts: row.attempts,
    failedAt: row.expires_at,
  };
}

/** Security events the receiver did not accept in time: list them and send them again. */
export function webhookRoutes(deps: AppDeps) {
  const app = new Hono();

  app.get("/v1/webhooks/failed", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const query = FailedWebhooksQuerySchema.parse({
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
      order: c.req.query("order"),
    });
    const page = await queryFailedWebhooks(deps.db, query);
    return c.json({ events: page.rows.map(failedEvent), nextCursor: page.nextCursor });
  });

  async function resend(c: Context, id?: string) {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const outbox = deps.eventOutbox!;
    if (!outbox.enabled) {
      return c.json(err("feature_disabled", "EVENT_WEBHOOK_URL is not configured"), 404);
    }
    const resent = await withTx(deps.db, async (tx) => {
      const count = await outbox.resend(tx, id);
      if (count > 0) {
        const target = id === undefined ? `events:${count}` : `event:${id}`;
        await audit(tx, "webhook.resent", target, "operator", reqMeta(c, deps.env));
      }
      return count;
    });
    if (id !== undefined && resent === 0) {
      return c.json(err("not_found", "failed event not found"), 404);
    }
    outbox.kick();
    return c.json({ resent });
  }

  app.post("/v1/webhooks/failed/resend", (c) => resend(c));
  app.post("/v1/webhooks/failed/:id/resend", (c) => resend(c, c.req.param("id")));

  return app;
}
