import { Hono } from "hono";
import {
  UserCreateRequestSchema,
  UserImportRequestSchema,
  UserImportRowSchema,
} from "@headless-auth/contracts";
import {
  hashPassword,
  normalizeEmail,
  normalizeUsername,
  parseImportedPasswordHash,
  uuidv7,
  type PasswordAlgorithm,
} from "@headless-auth/crypto";
import {
  getUserByEmail,
  getUserByUsername,
  insertUser,
  upsertPasswordCredential,
} from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { audit, reqMeta, type AuditMeta } from "../lib/audit.js";
import { authenticateOperator } from "../lib/operator-auth.js";
import { PASSWORD_FAILURE_TEXT } from "../lib/password-policy.js";
import { abortTx, transact } from "../lib/tx.js";
import { pairwiseSubForUser } from "../lib/user-resolution.js";

export const USER_IMPORT_PATH = "/v1/users/import";

/** Failure codes and the fixed text for each: messages never quote what was sent. */
const FAILURES = {
  bad_request: "invalid user fields",
  email_not_verified: "email requires email_verified: true",
  unsupported_password_hash: "password_hash must be bcrypt (cost 4-14) or argon2id (memory up to 256 MiB, memory x passes up to 768 MiB)",
  ...PASSWORD_FAILURE_TEXT,
  no_sign_in_method: "the user would have no enabled way to sign in",
  username_taken: "username is already taken",
  email_taken: "email is already taken",
} as const;
type Failure = keyof typeof FAILURES;

const isConflict = (code: Failure) => code === "username_taken" || code === "email_taken";
const failureBody = (code: Failure) => ({
  error: { code, message: FAILURES[code] },
  error_description: FAILURES[code],
});

interface NewUser {
  kind?: "human" | "service" | undefined;
  username?: string | undefined;
  email?: string | undefined;
  email_verified?: boolean | undefined;
  password?: string | undefined;
  password_hash?: string | undefined;
}

function normalizeUserFields(raw: unknown): unknown {
  if (!raw || typeof raw !== "object") return raw;
  const record = raw as Record<string, unknown>;
  return {
    ...record,
    ...(typeof record.username === "string"
      ? { username: normalizeUsername(record.username) }
      : {}),
    ...(typeof record.email === "string" ? { email: normalizeEmail(record.email) } : {}),
  };
}

async function createUser(
  deps: AppDeps,
  input: NewUser,
  meta: AuditMeta,
): Promise<{ sub: string } | { error: Failure }> {
  const kind = input.kind ?? "human";
  // Storing an unverified address would keep its real owner from registering.
  if (input.email && input.email_verified !== true) return { error: "email_not_verified" };

  let password: { hash: string; algorithm: PasswordAlgorithm } | null = null;
  if (input.password_hash !== undefined) {
    password = parseImportedPasswordHash(input.password_hash);
    if (!password) return { error: "unsupported_password_hash" };
  } else if (input.password !== undefined) {
    const refused = deps.passwordPolicy!.check(input.password, [input.username, input.email]);
    if (refused) return { error: refused };
  }

  // Without one, nobody could use the account and the janitor would delete it.
  // Service accounts authenticate via stateless API keys instead of human credentials.
  if (kind !== "service") {
    const hasPassword = input.password !== undefined || password !== null;
    const passwordSignIn =
      deps.env.PASSWORD_AUTH_ENABLED && hasPassword && Boolean(input.username ?? input.email);
    const emailSignIn = deps.env.EMAIL_AUTH_ENABLED && Boolean(input.email);
    if (!passwordSignIn && !emailSignIn) return { error: "no_sign_in_method" };
  }

  if (input.password !== undefined) {
    password = { hash: await hashPassword(input.password), algorithm: "argon2id" };
  }

  const result = await transact(deps.db, async (tx) => {
    if (input.username && (await getUserByUsername(tx, input.username))) {
      abortTx("username_taken");
    }
    if (input.email && (await getUserByEmail(tx, input.email))) abortTx("email_taken");
    const userId = uuidv7();
    const sub = pairwiseSubForUser(deps, userId);
    await insertUser(tx, {
      id: userId,
      username: input.username ?? null,
      pairwiseSub: sub,
      email: input.email ?? null,
      emailVerifiedAt: input.email ? Date.now() : null,
      kind,
    });
    if (password) {
      await upsertPasswordCredential(tx, {
        id: uuidv7(),
        userId,
        passwordHash: password.hash,
        algorithm: password.algorithm,
      });
    }
    await audit(tx, "user.created", sub, "operator", meta);
    return { sub };
  });
  return "error" in result ? { error: result.error as Failure } : result;
}

/** Operator-only account creation. Works whatever REGISTRATION_MODE says. */
export function userRoutes(deps: AppDeps) {
  const app = new Hono();

  app.post("/v1/users", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(
        { error: { code: "unauthorized", message: "invalid operator token" } },
        401,
      );
    }
    const body = UserCreateRequestSchema.parse(normalizeUserFields(await c.req.json()));
    const kind = body.kind ?? "human";
    if (kind === "service") {
      if (!deps.env.API_KEYS_ENABLED) {
        return c.json(
          { error: { code: "feature_disabled", message: "API keys are disabled" } },
          404,
        );
      }
      if (
        body.password !== undefined ||
        body.password_hash !== undefined ||
        body.email !== undefined ||
        body.email_verified !== undefined
      ) {
        return c.json(
          {
            error: {
              code: "bad_request",
              message: "service accounts cannot have passwords or email addresses",
            },
          },
          400,
        );
      }
    }
    const created = await createUser(deps, { ...body, kind }, reqMeta(c, deps.env));
    if ("error" in created) {
      return c.json(failureBody(created.error), isConflict(created.error) ? 409 : 400);
    }
    return c.json(
      {
        sub: created.sub,
        kind,
        username: body.username ?? null,
        email: body.email ?? null,
        emailVerified: body.email !== undefined,
        status: "active",
      },
      201,
    );
  });

  // Each row commits on its own, so a bad row never blocks the rest and the same
  // file can be sent again: users that already exist come back as conflicts.
  app.post(USER_IMPORT_PATH, async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(
        { error: { code: "unauthorized", message: "invalid operator token" } },
        401,
      );
    }
    const { users } = UserImportRequestSchema.parse(await c.req.json());
    const meta = reqMeta(c, deps.env);
    const counts = { created: 0, conflicts: 0, invalid: 0 };
    const results: Record<string, unknown>[] = [];
    for (const [index, raw] of users.entries()) {
      const rawRef = (raw as { ref?: unknown } | null)?.ref;
      const row = {
        index,
        ...(typeof rawRef === "string" && rawRef.length <= 256 ? { ref: rawRef } : {}),
      };
      const parsed = UserImportRowSchema.safeParse(normalizeUserFields(raw));
      const outcome = parsed.success
        ? await createUser(deps, parsed.data, meta)
        : { error: "bad_request" as const };
      if ("sub" in outcome) {
        counts.created += 1;
        results.push({ ...row, status: "created", sub: outcome.sub });
      } else {
        const conflict = isConflict(outcome.error);
        counts[conflict ? "conflicts" : "invalid"] += 1;
        const fields = parsed.success
          ? undefined
          : [...new Set(parsed.error.issues.map((issue) => String(issue.path[0] ?? "")))];
        results.push({
          ...row,
          status: conflict ? "conflict" : "invalid",
          code: outcome.error,
          message:
            FAILURES[outcome.error] +
            (fields?.some(Boolean) ? `: ${fields.filter(Boolean).join(", ")}` : ""),
        });
      }
    }
    return c.json({ ...counts, results });
  });

  return app;
}
