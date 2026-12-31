import { POSTGRES_ADVISORY_LOCKS, withTx, type Db } from "./client.js";

export interface PruneReport {
  expiredAuthRequests: number;
  authorizationCodes: number;
  assertions: number;
  authRequests: number;
  emailVerifications: number;
  emailOutbox: number;
  webhookOutbox: number;
  powChallenges: number;
  registrationInvites: number;
  pendingTotpCredentials: number;
  apiKeys: number;
  orphanUsers: number;
  auditEvents: number;
  rateLimitCounters: number;
}

const emptyReport = (): PruneReport => ({
  expiredAuthRequests: 0,
  authorizationCodes: 0,
  assertions: 0,
  authRequests: 0,
  emailVerifications: 0,
  emailOutbox: 0,
  webhookOutbox: 0,
  powChallenges: 0,
  registrationInvites: 0,
  pendingTotpCredentials: 0,
  apiKeys: 0,
  orphanUsers: 0,
  auditEvents: 0,
  rateLimitCounters: 0,
});

/**
 * Expire and purge time-bounded service state. All timestamps are epoch ms.
 * On PostgreSQL a non-blocking advisory lock makes the sweep single-winner
 * across pods; other pods skip that tick and try again on the next interval.
 */
export async function pruneExpired(db: Db, at = Date.now()): Promise<PruneReport> {
  const hourAgo = at - 60 * 60 * 1000;
  const dayAgo = at - 24 * 60 * 60 * 1000;
  const sevenDaysAgo = at - 7 * 24 * 60 * 60 * 1000;
  const thirtyDaysAgo = at - 30 * 24 * 60 * 60 * 1000;
  const ninetyDaysAgo = at - 90 * 24 * 60 * 60 * 1000;

  return withTx(db, async (tx) => {
    let advisoryLockHeld = false;
    if (tx.dialect === "postgres") {
      const lock = await tx.get<{ locked: boolean }>(
        `SELECT pg_try_advisory_lock(CAST(? AS bigint)) AS locked`,
        POSTGRES_ADVISORY_LOCKS.janitor,
      );
      advisoryLockHeld = lock?.locked === true;
      if (!advisoryLockHeld) return emptyReport();
    }

    try {
      const expiredAuthRequests = Number(
        (
          await tx.run(
            `UPDATE auth_requests SET status = 'expired'
             WHERE status = 'pending' AND expires_at <= ?`,
            at,
          )
        ).changes,
      );

      const authorizationCodes = Number(
        (
          await tx.run(
            `DELETE FROM authorization_codes
             WHERE (consumed_at IS NOT NULL AND consumed_at < ?)
                OR (consumed_at IS NULL AND expires_at < ?)`,
            dayAgo,
            dayAgo,
          )
        ).changes,
      );

      const assertions = Number(
        (await tx.run(`DELETE FROM assertions WHERE issued_at < ?`, thirtyDaysAgo)).changes,
      );

      const authRequests = Number(
        (
          await tx.run(
            `DELETE FROM auth_requests
             WHERE created_at < ?
                OR (status = 'expired' AND expires_at < ?)`,
            thirtyDaysAgo,
            dayAgo,
          )
        ).changes,
      );

      const emailVerifications = Number(
        (
          await tx.run(
            `DELETE FROM email_verifications
             WHERE (consumed_at IS NOT NULL AND consumed_at < ?)
                OR (consumed_at IS NULL AND expires_at < ?)`,
            sevenDaysAgo,
            sevenDaysAgo,
          )
        ).changes,
      );

      const emailOutbox = Number(
        (await tx.run(`DELETE FROM email_outbox WHERE expires_at < ?`, hourAgo)).changes,
      );

      // Failed events stay a while, so an operator can send them again.
      const webhookOutbox = Number(
        (await tx.run(`DELETE FROM webhook_outbox WHERE expires_at < ?`, thirtyDaysAgo)).changes,
      );

      const powChallenges = Number(
        (
          await tx.run(
            `DELETE FROM pow_challenges
             WHERE (consumed_at IS NOT NULL AND consumed_at < ?)
                OR (consumed_at IS NULL AND expires_at < ?)`,
            hourAgo,
            hourAgo,
          )
        ).changes,
      );

      const registrationInvites = Number(
        (
          await tx.run(
            `DELETE FROM registration_invites
             WHERE (consumed_at IS NOT NULL AND consumed_at < ?)
                OR (consumed_at IS NULL AND expires_at < ?)`,
            sevenDaysAgo,
            sevenDaysAgo,
          )
        ).changes,
      );

      const pendingTotpCredentials = Number(
        (
          await tx.run(
            `DELETE FROM totp_credentials WHERE confirmed_at IS NULL AND created_at < ?`,
            hourAgo,
          )
        ).changes,
      );

      // Erased-user tombstones leave once expired; normal expired keys stay 30 days.
      const apiKeys = Number(
        (
          await tx.run(
            `DELETE FROM api_keys
             WHERE (user_id IS NULL AND expires_at <= ?)
                OR expires_at < ?`,
            at,
            thirtyDaysAgo,
          )
        ).changes,
      );

      // A verified email is a sign-in method (email codes), so its owner is never an
      // orphan: users may revoke their last passkey while they still have one.
      // Service accounts and API-key-bearing users are also never orphans.
      const orphanUsers = Number(
        (
          await tx.run(
            `DELETE FROM users
             WHERE created_at < ?
               AND kind = 'human'
               AND email_verified_at IS NULL
               AND NOT EXISTS (
                 SELECT 1 FROM webauthn_credentials c WHERE c.user_id = users.id
               )
               AND NOT EXISTS (
                 SELECT 1 FROM password_credentials p WHERE p.user_id = users.id
               )
               AND NOT EXISTS (
                 SELECT 1 FROM api_keys k WHERE k.user_id = users.id
               )`,
            dayAgo,
          )
        ).changes,
      );

      // Record the highest chained row we are about to prune so GET /v1/audit/verify
      // distinguishes retention pruning from illicit head deletion.
      if (tx.dialect === "postgres") {
        await tx.get(`SELECT id FROM audit_chain_state WHERE id = 1 FOR UPDATE`);
      }
      const state = await tx.get<{ pruned_through_seq: number }>(
        `SELECT pruned_through_seq FROM audit_chain_state WHERE id = 1`,
      );
      let prunedThroughSeq = Number(state?.pruned_through_seq ?? 0);
      if (state) {
        const tailToPrune = await tx.get<{ chain_seq: number; integrity_mac: string | null }>(
          `SELECT chain_seq, integrity_mac FROM audit_events
           WHERE created_at < ? AND chain_seq IS NOT NULL
           ORDER BY chain_seq DESC
           LIMIT 1`,
          ninetyDaysAgo,
        );
        if (tailToPrune && Number(tailToPrune.chain_seq) > prunedThroughSeq) {
          prunedThroughSeq = Number(tailToPrune.chain_seq);
          await tx.run(
            `UPDATE audit_chain_state
             SET pruned_through_seq = ?, pruned_through_mac = ?
             WHERE id = 1`,
            prunedThroughSeq,
            tailToPrune.integrity_mac,
          );
        }
      }

      const auditEvents = Number(
        (
          await tx.run(
            `DELETE FROM audit_events
             WHERE (chain_seq IS NULL AND created_at < ?)
                OR (chain_seq IS NOT NULL AND chain_seq <= ?)`,
            ninetyDaysAgo,
            prunedThroughSeq,
          )
        ).changes,
      );

      const rateLimitCounters =
        tx.dialect === "postgres"
          ? Number(
              (
                await tx.run(
                  `DELETE FROM ratelimit_counters WHERE expires_at <= ?`,
                  at,
                )
              ).changes,
            )
          : 0;

      return {
        expiredAuthRequests,
        authorizationCodes,
        assertions,
        authRequests,
        emailVerifications,
        emailOutbox,
        webhookOutbox,
        powChallenges,
        registrationInvites,
        pendingTotpCredentials,
        apiKeys,
        orphanUsers,
        auditEvents,
        rateLimitCounters,
      };
    } finally {
      if (advisoryLockHeld) {
        await tx.get(
          `SELECT pg_advisory_unlock(CAST(? AS bigint)) AS unlocked`,
          POSTGRES_ADVISORY_LOCKS.janitor,
        );
      }
    }
  });
}
