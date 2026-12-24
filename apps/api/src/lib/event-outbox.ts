import type { Env } from "@headless-auth/config";
import { uuidv7 } from "@headless-auth/crypto";
import { enqueueWebhookOutbox, requeueFailedWebhooks, type Db } from "@headless-auth/db";
import { signWebhookPayload } from "@headless-auth/email";
import { createOutbox, OutboxSendError, type OutboxOptions, type OutboxWorker } from "./outbox.js";
import { recordHttpClientRequest } from "./otel.js";

export interface SecurityEvent {
  /** Event type, using the same action vocabulary as the audit log. */
  type: string;
  /** Pairwise subject the event concerns. Null when it concerns a role or group. */
  sub: string | null;
  /** Actor that triggered the event (for example `operator` or `user:<sub>`). */
  actor: string;
  /** Event-specific details. Stored in the clear until delivered, so never a secret or an address. */
  data?: Record<string, unknown> | undefined;
}

/** The queue for signed security events to EVENT_WEBHOOK_URL. */
export interface EventOutbox extends OutboxWorker {
  /**
   * Queue an event inside the transaction that makes the change, then `kick()` after the commit.
   * Does nothing unless EVENT_WEBHOOK_URL and EVENT_WEBHOOK_SECRET are both set.
   */
  enqueue(tx: Db, event: SecurityEvent): Promise<void>;
  /**
   * Queue a failed event again, or all of them without an `id`, for another 72 hours. The body
   * stays the same. Returns how many; `kick()` after the commit.
   */
  resend(tx: Db, id?: string): Promise<number>;
}

export interface EventOutboxOptions extends Pick<OutboxOptions, "db" | "now" | "random" | "log"> {
  env: Partial<Pick<Env, "EVENT_WEBHOOK_URL" | "EVENT_WEBHOOK_SECRET">>;
}

/** Long enough for a receiver that broke on a Friday evening. */
const LIFETIME_MS = 72 * 60 * 60_000;
const TIMEOUT_MS = 5_000;

/** Every failure is worth another try: a wrong path or secret on the receiver gets fixed too. */
const retryable = (code: string) => new OutboxSendError(code, { retryable: true });

async function post(url: string, secret: string, body: string, timestampSeconds: number) {
  const { hostname, pathname } = new URL(url);
  const start = performance.now();
  let status: number | undefined;
  let errorType: string | undefined;
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-headless-auth-signature": signWebhookPayload(secret, timestampSeconds, body),
      },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    status = res.status;
    // Nothing in the reply matters; reading it frees the connection.
    await res.body?.cancel();
    if (!res.ok) throw retryable(`http_${res.status}`);
  } catch (error) {
    const failure =
      error instanceof OutboxSendError
        ? error
        : retryable(error instanceof Error && error.name === "TimeoutError" ? "timeout" : "network");
    errorType = failure.code;
    throw failure;
  } finally {
    recordHttpClientRequest({
      method: "POST",
      serverAddress: hostname,
      route: pathname,
      durationSeconds: (performance.now() - start) / 1000,
      ...(status !== undefined ? { status } : {}),
      ...(errorType ? { errorType } : {}),
    });
  }
}

export function createEventOutbox(options: EventOutboxOptions): EventOutbox {
  const { env, ...rest } = options;
  const now = options.now ?? Date.now;

  const worker = createOutbox({
    ...rest,
    table: "webhook_outbox",
    name: "event_webhook",
    service: "headless-auth-api",
    enabled: () => Boolean(env.EVENT_WEBHOOK_URL && env.EVENT_WEBHOOK_SECRET),
    retryScheduleMs: [5_000, 30_000, 120_000, 600_000],
    retryCapMs: 1_800_000,
    keepFailed: true,
    // Signed on each attempt: receivers reject an old timestamp. The body, and so its id, stays.
    send: (row) =>
      post(
        env.EVENT_WEBHOOK_URL!,
        env.EVENT_WEBHOOK_SECRET!,
        row.payload,
        Math.floor(now() / 1000),
      ),
  });

  return Object.assign(worker, {
    async enqueue(tx: Db, event: SecurityEvent) {
      if (!worker.enabled) return;
      const id = uuidv7();
      const at = now();
      await enqueueWebhookOutbox(tx, {
        id,
        kind: event.type,
        payload: JSON.stringify({
          id,
          type: event.type,
          occurredAt: new Date(at).toISOString(),
          sub: event.sub,
          actor: event.actor,
          ...(event.data ? { data: event.data } : {}),
        }),
        expiresAt: at + LIFETIME_MS,
        at,
      });
    },

    async resend(tx: Db, id?: string) {
      const at = now();
      return requeueFailedWebhooks(tx, { at, expiresAt: at + LIFETIME_MS, id });
    },
  });
}
