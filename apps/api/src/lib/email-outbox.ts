import { openSecret, sealSecret, uuidv7 } from "@headless-auth/crypto";
import {
  claimDueEmailOutbox,
  deleteEmailOutbox,
  enqueueEmailOutbox,
  releaseEmailOutbox,
  rescheduleEmailOutbox,
  type Db,
  type EmailOutboxRow,
} from "@headless-auth/db";
import { EmailSendError, type EmailMessage, type EmailProvider } from "@headless-auth/email";

/**
 * Transactional outbox for auth email.
 *
 * A route writes the mail in the same transaction as the code it carries, so a mail exists exactly
 * when its code does. This worker, a plain timer in the API process, claims due rows with a lease,
 * hands them to the provider and deletes them. Several replicas share one database and one queue:
 * the claim is a single atomic statement, and every write that follows is conditional on the claim
 * token, so a replica that stalled past its lease cannot undo the one that took over.
 *
 * Delivery is at-least-once. A crash after the provider accepted a mail but before the row was
 * deleted sends it again once the lease ends, with the same message `id`.
 */

export interface EmailCounter {
  kind: string;
  provider: string;
  result: EmailResult;
  count: number;
}

export type EmailResult = "accepted" | "retry" | "failed" | "undecryptable";

export interface EmailOutbox {
  /** False when the provider is `disabled`: nothing is queued or sent. */
  readonly enabled: boolean;
  /** Queue a mail inside the caller's transaction. */
  enqueue(tx: Db, message: EmailMessage): Promise<void>;
  /** Run a pass now, without waiting for the next tick. Never throws. */
  kick(): void;
  /** Run one pass and wait for it. A call during a pass makes the pass run once more afterwards. */
  runOnce(at?: number): Promise<void>;
  /** Resolves once no pass is running. */
  idle(): Promise<void>;
  /** Start the periodic tick. */
  start(): void;
  /** Stop ticking, give the pass in flight up to `timeoutMs`, and hand back unstarted rows. */
  stop(timeoutMs?: number): Promise<void>;
  /** Per-process outcome counters for /metrics. */
  counters(): EmailCounter[];
}

export interface EmailOutboxOptions {
  db: Db;
  provider: EmailProvider;
  /** Seals the queued message. Identical on every replica. */
  key: string;
  now?: () => number;
  /** Returns [0, 1). Spreads ticks and retries. */
  random?: () => number;
  /** Receives one entry per outcome. Entries never hold an address, code, link or body. */
  log?: (entry: Record<string, unknown>) => void;
  batchSize?: number;
  concurrency?: number;
  leaseMs?: number;
  tickMs?: number;
  tickJitterMs?: number;
}

const RETRY_SCHEDULE_MS = [5_000, 15_000, 45_000, 120_000];
const RETRY_CAP_MS = 300_000;
const UNDECRYPTABLE_RETRY_MS = 300_000;
/** Do not start a send with less lease than this left: the provider timeout is ~10 s. */
const LEASE_SAFETY_MS = 15_000;

function defaultLog(entry: Record<string, unknown>): void {
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    service: "headless-auth-email",
    ...entry,
  });
  if (entry.level === "warn") console.warn(line);
  else console.log(line);
}

export function createEmailOutbox(options: EmailOutboxOptions): EmailOutbox {
  const { db, provider, key } = options;
  const now = options.now ?? Date.now;
  const random = options.random ?? Math.random;
  const log = options.log ?? defaultLog;
  const batchSize = options.batchSize ?? 10;
  const concurrency = Math.max(1, options.concurrency ?? 3);
  const leaseMs = options.leaseMs ?? 60_000;
  const tickMs = options.tickMs ?? 3_000;
  const tickJitterMs = options.tickJitterMs ?? 1_000;
  const enabled = provider.name !== "disabled";
  const leaseSafetyMs = Math.min(LEASE_SAFETY_MS, Math.floor(leaseMs / 4));

  const counts = new Map<string, EmailCounter>();
  let running: Promise<void> | null = null;
  let again = false;
  let stopping = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const count = (kind: string, result: EmailResult): void => {
    const id = `${kind}|${provider.name}|${result}`;
    const entry = counts.get(id) ?? { kind, provider: provider.name, result, count: 0 };
    entry.count += 1;
    counts.set(id, entry);
  };

  const record = (
    row: EmailOutboxRow,
    result: EmailResult,
    extra: { code?: string; nextInMs?: number } = {},
  ): void => {
    count(row.kind, result);
    log({
      level: result === "accepted" ? "info" : "warn",
      msg: "email_submission",
      result,
      id: row.id,
      kind: row.kind,
      provider: provider.name,
      attempt: row.attempts,
      ...(extra.code ? { code: extra.code } : {}),
      ...(extra.nextInMs !== undefined ? { next_in_ms: extra.nextInMs } : {}),
    });
  };

  const retryDelay = (attempts: number, error: EmailSendError | null): number => {
    const base = RETRY_SCHEDULE_MS[attempts - 1] ?? RETRY_CAP_MS;
    const jittered = Math.round(base * (0.8 + 0.4 * random()));
    return Math.max(jittered, error?.retryAfterMs ?? 0);
  };

  /** A write after the send can fail (database down). The lease then ends and the row is retried. */
  const settle = async (what: string, row: EmailOutboxRow, write: () => Promise<boolean>) => {
    try {
      await write();
    } catch (error) {
      log({
        level: "warn",
        msg: "email_outbox_write_failed",
        step: what,
        id: row.id,
        error: error instanceof Error ? error.name : "Error",
      });
    }
  };

  async function deliver(row: EmailOutboxRow, token: string): Promise<void> {
    let message: EmailMessage;
    try {
      message = JSON.parse(
        Buffer.from(
          openSecret(row.payload, key, {
            context: "email-outbox",
            aad: `${row.id}:${row.kind}`,
          }),
        ).toString("utf8"),
      ) as EmailMessage;
    } catch {
      // Another replica may hold the right key. Never delete what we cannot read.
      record(row, "undecryptable", { nextInMs: UNDECRYPTABLE_RETRY_MS });
      await settle("reschedule", row, () =>
        rescheduleEmailOutbox(db, row.id, token, now() + UNDECRYPTABLE_RETRY_MS),
      );
      return;
    }

    try {
      await provider.send(message);
    } catch (thrown) {
      const error =
        thrown instanceof EmailSendError
          ? thrown
          : new EmailSendError("unexpected", { retryable: true });
      if (!error.retryable) {
        record(row, "failed", { code: error.code });
        await settle("delete", row, () => deleteEmailOutbox(db, row.id, token));
        return;
      }
      const delay = retryDelay(row.attempts, error);
      const next = now() + delay;
      if (next >= row.expires_at) {
        record(row, "failed", { code: error.code });
        await settle("delete", row, () => deleteEmailOutbox(db, row.id, token));
        return;
      }
      record(row, "retry", { code: error.code, nextInMs: delay });
      await settle("reschedule", row, () => rescheduleEmailOutbox(db, row.id, token, next));
      return;
    }

    record(row, "accepted");
    await settle("delete", row, () => deleteEmailOutbox(db, row.id, token));
  }

  async function pass(at: number): Promise<void> {
    const token = uuidv7();
    const rows = await claimDueEmailOutbox(db, { at, limit: batchSize, leaseMs, token });
    if (rows.length === 0) return;

    const queue = [...rows];
    const unstarted: string[] = [];
    const lane = async (): Promise<void> => {
      for (let row = queue.shift(); row; row = queue.shift()) {
        const leaseLeft = (row.claimed_until ?? 0) - now();
        if (stopping || leaseLeft < leaseSafetyMs) {
          unstarted.push(row.id);
          continue;
        }
        await deliver(row, token);
      }
    };
    await Promise.all(Array.from({ length: Math.min(concurrency, rows.length) }, lane));
    if (unstarted.length > 0) {
      await settle("release", rows[0]!, async () => (await releaseEmailOutbox(db, unstarted, token)) > 0);
    }
  }

  function runOnce(at?: number): Promise<void> {
    if (!enabled || stopping) return Promise.resolve();
    if (running) {
      again = true;
      return running;
    }
    running = (async () => {
      try {
        let first = true;
        do {
          again = false;
          await pass(first && at !== undefined ? at : now());
          first = false;
        } while (again && !stopping);
      } finally {
        running = null;
      }
    })();
    return running;
  }

  const safely = (): Promise<void> =>
    runOnce().catch((error: unknown) => {
      log({
        level: "warn",
        msg: "email_outbox_pass_failed",
        error: error instanceof Error ? error.name : "Error",
      });
    });

  const schedule = (): void => {
    const delay = Math.max(1, tickMs + Math.round((random() * 2 - 1) * tickJitterMs));
    timer = setTimeout(() => {
      timer = null;
      void safely().finally(() => {
        if (!stopping && enabled) schedule();
      });
    }, delay);
    timer.unref();
  };

  return {
    enabled,

    async enqueue(tx, message) {
      if (!enabled) return;
      const payload = sealSecret(Buffer.from(JSON.stringify(message), "utf8"), key, {
        context: "email-outbox",
        aad: `${message.id}:${message.kind}`,
      });
      await enqueueEmailOutbox(tx, {
        id: message.id,
        userId: message.userId ?? null,
        kind: message.kind,
        payload,
        expiresAt: message.expiresAt,
        at: now(),
      });
    },

    kick() {
      if (!enabled || stopping) return;
      void safely();
    },

    runOnce,

    async idle() {
      while (running) await running.catch(() => {});
    },

    start() {
      if (!enabled || timer || stopping) return;
      schedule();
    },

    async stop(timeoutMs = 5_000) {
      stopping = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      let timeout: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([
        this.idle(),
        new Promise<void>((resolve) => {
          timeout = setTimeout(resolve, timeoutMs);
        }),
      ]);
      clearTimeout(timeout);
    },

    counters() {
      return [...counts.values()].map((entry) => ({ ...entry }));
    },
  };
}
