import { Hono } from "hono";
import { EmailTestRequestSchema } from "@headless-auth/contracts";
import { uuidv7 } from "@headless-auth/crypto";
import { EmailSendError } from "@headless-auth/email";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import { authenticateOperator } from "../lib/operator-auth.js";
import { rateLimitExceeded } from "../lib/route-rate-limit.js";

const err = (code: string, message: string) => ({
  error: { code, message },
  error_description: message,
});

/**
 * Operator test send. It goes straight through the provider and waits for the answer, so it proves
 * the whole path (connection, login, sender, recipient) that the boot check cannot. The reply
 * carries a reason code only: provider replies can echo the address or a credential.
 */
export function emailTestRoutes(deps: AppDeps) {
  const app = new Hono();

  app.post("/v1/email/test", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const body = EmailTestRequestSchema.parse(await c.req.json());
    const provider = deps.email!;

    if (provider.name === "disabled") return c.json({ ok: false, reason: "email_disabled" });

    if (
      await rateLimitExceeded(deps, c, [
        { key: "email-test", limit: 3, windowSeconds: 600, perIp: false },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many test emails; try again later"), 429);
    }

    const sample = deps.emailComposer!.compose({
      kind: "email_login",
      to: body.to,
      code: `test_${uuidv7().replaceAll("-", "")}`,
      expiresAt: Date.now() + deps.env.EMAIL_VERIFICATION_TTL_SECONDS * 1000,
    });
    let reason: string | null = null;
    try {
      await provider.send({ ...sample, subject: `[Test] ${sample.subject}` });
    } catch (error) {
      reason = error instanceof EmailSendError ? error.code : "unexpected";
    }

    await audit(
      deps.db,
      "email.test_sent",
      `${provider.name}:${reason ?? "ok"}`,
      "operator",
      reqMeta(c, deps.env),
    );
    return c.json(reason === null ? { ok: true } : { ok: false, reason });
  });

  return app;
}
