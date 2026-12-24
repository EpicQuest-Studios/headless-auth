import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createDb } from "../src/index.js";

const TEST_POSTGRES_URL = process.env.TEST_POSTGRES_URL;

(TEST_POSTGRES_URL ? describe : describe.skip)("schema upgrade on PostgreSQL", () => {
  it("adds a new column to an existing database and keeps its rows", async () => {
    const postgresSchema = `upgrade_${randomUUID().slice(0, 8)}`;
    const admin = await createDb(TEST_POSTGRES_URL!, { postgresPoolMax: 1 });
    await admin.exec(`CREATE SCHEMA ${postgresSchema}`);
    const url = new URL(TEST_POSTGRES_URL!);
    url.searchParams.set("search_path", postgresSchema);
    const open = () => createDb(url.href, { postgresSchema, postgresPoolMax: 2 });
    let db = await open();
    try {
      await db.exec("ALTER TABLE audit_events DROP COLUMN integrity_key_id");
      await db.run("INSERT INTO audit_events (actor, action, created_at) VALUES ('sys', 'boot', 2)");
      await db.close();
      db = await open();
      expect(await db.all("SELECT action, integrity_key_id FROM audit_events")).toEqual([
        { action: "boot", integrity_key_id: null },
      ]);
    } finally {
      await db.close();
      await admin.exec(`DROP SCHEMA ${postgresSchema} CASCADE`);
      await admin.close();
    }
  }, 60_000);
});
