import { uuidv7 } from "@headless-auth/crypto";
import {
  claimDueOutbox,
  deleteOutbox,
  expireOutbox,
  releaseOutbox,
  rescheduleOutbox,
  type Db,
  type OutboxRow,
  type OutboxTable,
} from "@headless-auth/db";

/**
 * Worker for a transactional outbox: `email_outbox` and `webhook_outbox`.
 *
 * A route writes a row in the same transaction as the change it reports, so the row exists exactly
 * when the change does. This worker, a plain timer in the API process, claims due rows with a lease,
 * hands them over and deletes them. Several replicas share one database and one queue: the claim is
 * a single atomic statement, and every write that follows is conditional on the claim token, so a
 * replica that stalled past its lease cannot undo the one that took over.
 *
 * Delivery is at-least-once. A crash after the receiver accepted a row but before it was deleted
 * sends it again once the lease ends, with the same `id`.
 */

export type OutboxResult = "accepted" | "retry" | "failed" | "undecryptable";

export interface OutboxCounter {
  kind: string;
  result: OutboxResult;
  count: number;
}

/** What a handler throws. Anything else counts as a retryable `unexpected`. */
export class OutboxSendError extends Error {
  /** Short and safe to log: never an address, a body, a URL or a credential. */
  readonly code: string;
  readonly retryable: boolean;
  readonly retryAfterMs: number | undefined;
  constructor(code: string, options: { retryable: boolean; retryAfterMs?: number | undefined }) {
    super(code);
    this.name = "OutboxSendError";
    this.code = code;
    this.retryable = options.retryable;
    this.retryAfterMs = options.retryAfterMs;
  }
}

/** This process cannot read the row. Another replica may, so it is kept. */
export class OutboxUnreadableError extends Error {}

export interface OutboxWorker {
  /** False when there is nowhere to send to: nothing is queued or sent. */
  readonly enabled: boolean;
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
  counters(): OutboxCounter[];
}

export interface OutboxOptions {
  db: Db;
  table: OutboxTable;
  /** Prefix of every log message, for example `email`. */
  name: string;
  /** The `service` field of every log line. */
  service: string;
  enabled: () => boolean;
  /** Hand one row over. Resolves when the receiver accepted it. */
  send: (row: OutboxRow) => Promise<void>;
  /** Pause after each failed attempt; the cap applies after the last one. */
  retryScheduleMs: readonly number[];
  retryCapMs: number;
  /** Keep a row that was given up on, past its `expires_at`, instead of deleting it. */
  keepFailed?: boolean;
  /** Added to each outcome's log entry. */
  logFields?: Record<string, unknown>;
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

const UNDECRYPTABLE_RETRY_MS = 300_000;
/** Do not start a send with less lease than this left: the provider timeout is ~10 s. */
const LEASE_SAFETY_MS = 15_000;

function logTo(service: string) {
  return (entry: Record<string, unknown>): void => {
    const line = JSON.stringify({ ts: new Date().toISOString(), service, ...entry });
    if (entry.level === "warn") console.warn(line);
    else console.log(line);
  };
}

export function createOutbox(options: OutboxOptions): OutboxWorker {
  const { db, table, name, enabled } = options;
  const now = options.now ?? Date.now;
  const random = options.random ?? Math.random;
  const log = options.log ?? logTo(options.service);
  const batchSize = options.batchSize ?? 10;
  const concurrency = Math.max(1, options.concurrency ?? 3);
  const leaseMs = options.leaseMs ?? 60_000;
  const tickMs = options.tickMs ?? 3_000;
  const tickJitterMs = options.tickJitterMs ?? 1_000;
  const leaseSafetyMs = Math.min(LEASE_SAFETY_MS, Math.floor(leaseMs / 4));

  const counts = new Map<string, OutboxCounter>();
  let running: Promise<void> | null = null;
  let again = false;
  let stopping = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const count = (kind: string, result: OutboxResult): void => {
    const id = `${kind}|${result}`;
    const entry = counts.get(id) ?? { kind, result, count: 0 };
    entry.count += 1;
    counts.set(id, entry);
  };

  const record = (
    row: OutboxRow,
    result: OutboxResult,
    extra: { code?: string; nextInMs?: number } = {},
  ): void => {
    count(row.kind, result);
    log({
      level: result === "accepted" ? "info" : "warn",
      msg: `${name}_submission`,
      result,
      id: row.id,
      kind: row.kind,
      ...options.logFields,
      attempt: row.attempts,
      ...(extra.code ? { code: extra.code } : {}),
      ...(extra.nextInMs !== undefined ? { next_in_ms: extra.nextInMs } : {}),
    });
  };

  const retryDelay = (attempts: number, error: OutboxSendError | null): number => {
    const base = options.retryScheduleMs[attempts - 1] ?? options.retryCapMs;
    const jittered = Math.round(base * (0.8 + 0.4 * random()));
    return Math.max(jittered, error?.retryAfterMs ?? 0);
  };

  /** A write after the send can fail (database down). The lease then ends and the row is retried. */
  const settle = async (what: string, row: OutboxRow, write: () => Promise<boolean>) => {
    try {
      await write();
    } catch (error) {
      log({
        level: "warn",
        msg: `${name}_outbox_write_failed`,
        step: what,
        id: row.id,
        error: error instanceof Error ? error.name : "Error",
      });
    }
  };

  const giveUp = (row: OutboxRow, token: string, code: string): Promise<void> => {
    record(row, "failed", { code });
    return options.keepFailed
      ? settle("expire", row, () => expireOutbox(db, table, row.id, token, now()))
      : settle("delete", row, () => deleteOutbox(db, table, row.id, token));
  };

  /** True when the row was accepted. */
  async function deliver(row: OutboxRow, token: string): Promise<boolean> {
    try {
      await options.send(row);
    } catch (thrown) {
      if (thrown instanceof OutboxUnreadableError) {
        record(row, "undecryptable", { nextInMs: UNDECRYPTABLE_RETRY_MS });
        await settle("reschedule", row, () =>
          rescheduleOutbox(db, table, row.id, token, now() + UNDECRYPTABLE_RETRY_MS),
        );
        return false;
      }
      const error =
        thrown instanceof OutboxSendError
          ? thrown
          : new OutboxSendError("unexpected", { retryable: true });
      if (!error.retryable) {
        await giveUp(row, token, error.code);
        return false;
      }
      const delay = retryDelay(row.attempts, error);
      const next = now() + delay;
      if (next >= row.expires_at) {
        await giveUp(row, token, error.code);
        return false;
      }
      record(row, "retry", { code: error.code, nextInMs: delay });
      await settle("reschedule", row, () => rescheduleOutbox(db, table, row.id, token, next));
      return false;
    }

    record(row, "accepted");
    await settle("delete", row, () => deleteOutbox(db, table, row.id, token));
    return true;
  }

  async function pass(at: number): Promise<void> {
    const token = uuidv7();
    const rows = await claimDueOutbox(db, table, { at, limit: batchSize, leaseMs, token });
    if (rows.length === 0) return;

    const queue = [...rows];
    const unstarted: string[] = [];
    let accepted = false;
    const lane = async (): Promise<void> => {
      for (let row = queue.shift(); row; row = queue.shift()) {
        const leaseLeft = (row.claimed_until ?? 0) - now();
        if (stopping || leaseLeft < leaseSafetyMs) {
          unstarted.push(row.id);
          continue;
        }
        if (await deliver(row, token)) accepted = true;
      }
    };
    await Promise.all(Array.from({ length: Math.min(concurrency, rows.length) }, lane));
    // A full batch that got through: more may be waiting, so don't leave them for the next tick.
    if (accepted && rows.length === batchSize) again = true;
    if (unstarted.length > 0) {
      await settle("release", rows[0]!, async () => (await releaseOutbox(db, table, unstarted, token)) > 0);
    }
  }

  function runOnce(at?: number): Promise<void> {
    if (!enabled() || stopping) return Promise.resolve();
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
        msg: `${name}_outbox_pass_failed`,
        error: error instanceof Error ? error.name : "Error",
      });
    });

  const schedule = (): void => {
    const delay = Math.max(1, tickMs + Math.round((random() * 2 - 1) * tickJitterMs));
    timer = setTimeout(() => {
      timer = null;
      void safely().finally(() => {
        if (!stopping && enabled()) schedule();
      });
    }, delay);
    timer.unref();
  };

  return {
    get enabled() {
      return enabled();
    },

    kick() {
      if (!enabled() || stopping) return;
      void safely();
    },

    runOnce,

    async idle() {
      while (running) await running.catch(() => {});
    },

    start() {
      if (!enabled() || timer || stopping) return;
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
