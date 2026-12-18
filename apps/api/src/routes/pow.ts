import { Hono } from "hono";
import { z } from "zod";
import { POW_FLOW_GROUPS } from "@headless-auth/config";
import type { AppDeps } from "../app.js";
import { reqMeta } from "../lib/audit.js";
import { issuePowChallenge } from "../lib/pow.js";
import { rateLimitExceeded } from "../lib/route-rate-limit.js";

const err = (code: string, message: string) => ({ error: { code, message } });

const PowChallengeRequestSchema = z.object({
  flow: z.enum(POW_FLOW_GROUPS).optional(),
});

export function powRoutes(deps: AppDeps) {
  const app = new Hono();

  // Issue a single-use proof-of-work challenge. Clients normally never need to
  // call this directly: protected endpoints embed a fresh challenge in their
  // 403 pow_required/pow_invalid error envelopes. It exists for prefetch
  // parallelism and non-SDK clients.
  app.post("/v1/pow/challenge", async (c) => {
    if (!deps.env.POW_ENABLED) {
      return c.json(err("feature_disabled", "proof-of-work protection is disabled"), 403);
    }
    if (
      await rateLimitExceeded(deps, c, [
        { key: "pow-challenge", limit: 20, windowSeconds: 300 },
      ])
    ) {
      c.header("retry-after", "300");
      return c.json(err("rate_limited", "too many requests"), 429);
    }
    const rawText = await c.req.text();
    const rawJson: unknown = rawText.trim() === "" ? {} : JSON.parse(rawText);
    const body = PowChallengeRequestSchema.parse(rawJson);
    const ip = reqMeta(c, deps.env).ip ?? "unknown";
    return c.json(
      await issuePowChallenge(deps, { ip, group: body.flow ?? "any" }),
      201,
    );
  });

  return app;
}
