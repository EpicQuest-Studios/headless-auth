import { Hono } from "hono";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import {
  listJwksKeyDescriptors,
  retireJwksKey,
  rotateSigningKey,
} from "../lib/jwks.js";
import { authenticateOperator } from "../lib/operator-auth.js";

const err = (code: string, message: string) => ({
  error: { code, message },
  error_description: message,
});

/**
 * Operator-authenticated JWKS signing-key rotation and retirement surface.
 * Private key material never leaves the database or decryption helper.
 */
export function jwksRoutes(deps: AppDeps) {
  const app = new Hono();

  app.get("/v1/jwks/keys", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    return c.json({ keys: await listJwksKeyDescriptors(deps.db) });
  });

  app.post("/v1/jwks/rotate", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const result = await rotateSigningKey(deps.db, deps.env.JWKS_ENCRYPTION_KEY);
    await audit(
      deps.db,
      "jwks.rotated",
      result.activeKey.kid,
      "operator",
      reqMeta(c, deps.env),
    );
    return c.json(
      {
        activeKid: result.activeKey.kid,
        previousKids: result.previousKids,
        verifyingKids: result.verifyingKids,
      },
      201,
    );
  });

  app.delete("/v1/jwks/keys/:kid", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const kid = c.req.param("kid");
    const outcome = await retireJwksKey(deps.db, kid);
    if (outcome === "not_found") {
      return c.json(err("not_found", "signing key not found"), 404);
    }
    if (outcome === "active_key") {
      return c.json(
        err("active_key", "cannot retire the active signing key; rotate first"),
        409,
      );
    }
    await audit(deps.db, "jwks.key_retired", kid, "operator", reqMeta(c, deps.env));
    return c.json({ ok: true, kid });
  });

  return app;
}
