import { openSecret, sealSecret } from "@headless-auth/crypto";
import { enqueueEmailOutbox, type Db } from "@headless-auth/db";
import { EmailSendError, type EmailMessage, type EmailProvider } from "@headless-auth/email";
import {
  createOutbox,
  OutboxSendError,
  OutboxUnreadableError,
  type OutboxOptions,
  type OutboxWorker,
} from "./outbox.js";

/** The queue for auth email. Rows are sealed, because they hold addresses and one-time codes. */
export interface EmailOutbox extends OutboxWorker {
  /** The provider's name, for metrics. */
  readonly provider: string;
  /** Queue a mail inside the caller's transaction. */
  enqueue(tx: Db, message: EmailMessage): Promise<void>;
}

export interface EmailOutboxOptions
  extends Pick<
    OutboxOptions,
    | "db"
    | "now"
    | "random"
    | "log"
    | "batchSize"
    | "concurrency"
    | "leaseMs"
    | "tickMs"
    | "tickJitterMs"
  > {
  provider: EmailProvider;
  /** Seals the queued message. Identical on every replica. */
  key: string;
}

export function createEmailOutbox(options: EmailOutboxOptions): EmailOutbox {
  const { provider, key, ...rest } = options;
  const now = options.now ?? Date.now;
  const seal = (row: { id: string; kind: string }) => ({
    context: "email-outbox",
    aad: `${row.id}:${row.kind}`,
  });

  const worker = createOutbox({
    ...rest,
    table: "email_outbox",
    name: "email",
    service: "headless-auth-email",
    logFields: { provider: provider.name },
    enabled: () => provider.name !== "disabled",
    retryScheduleMs: [5_000, 15_000, 45_000, 120_000],
    retryCapMs: 300_000,
    async send(row) {
      let message: EmailMessage;
      try {
        message = JSON.parse(
          Buffer.from(openSecret(row.payload, key, seal(row))).toString("utf8"),
        ) as EmailMessage;
      } catch {
        // Another replica may hold the right key.
        throw new OutboxUnreadableError();
      }
      try {
        await provider.send(message);
      } catch (error) {
        throw error instanceof EmailSendError ? new OutboxSendError(error.code, error) : error;
      }
    },
  });

  return Object.assign(worker, {
    provider: provider.name,
    async enqueue(tx: Db, message: EmailMessage) {
      if (!worker.enabled) return;
      await enqueueEmailOutbox(tx, {
        id: message.id,
        userId: message.userId ?? null,
        kind: message.kind,
        payload: sealSecret(Buffer.from(JSON.stringify(message), "utf8"), key, seal(message)),
        expiresAt: message.expiresAt,
        at: now(),
      });
    },
  });
}
