import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  consumePowChallenge,
  createDb,
  insertPowChallenge,
  withTx,
  type Db,
} from "../src/index.js";

let db: Db;

beforeEach(async () => {
  db = await createDb(":memory:");
  await db.exec("CREATE TABLE notes (id TEXT PRIMARY KEY)");
});

afterEach(() => db.close());

const add = (on: Db, id: string) => on.run("INSERT INTO notes (id) VALUES (?)", id);
const ids = async (on: Db) =>
  (await on.all<{ id: string }>("SELECT id FROM notes ORDER BY id")).map((row) => row.id);

/** A transaction that has written "inside" and stays open until `finish` is called. */
function openTransaction(outcome: "commit" | "abort") {
  const written = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const done = withTx(db, async (tx) => {
    await add(tx, "inside");
    written.resolve();
    await release.promise;
    if (outcome === "abort") throw new Error("abort");
  }).catch((error: Error) => error.message);
  return { written: written.promise, finish: () => (release.resolve(), done) };
}

describe("SQLite: statements outside a transaction", () => {
  it("keep their write when another request's transaction aborts", async () => {
    const other = openTransaction("abort");
    await other.written;
    const write = add(db, "outside");
    expect(await other.finish()).toBe("abort");
    expect((await write).changes).toBe(1);
    expect(await ids(db)).toEqual(["outside"]);
  });

  it("never see rows that are not committed", async () => {
    const other = openTransaction("abort");
    await other.written;
    const read = ids(db);
    await other.finish();
    expect(await read).toEqual([]);
  });

  it("cannot have a used proof-of-work handed back by somebody else's abort", async () => {
    await insertPowChallenge(db, {
      id: "pow",
      challenge: "c",
      difficulty: 1,
      expiresAt: Date.now() + 60_000,
    });
    const other = openTransaction("abort");
    await other.written;
    const used = consumePowChallenge(db, "pow");
    await other.finish();
    expect(await used).toBe(true);
    expect(await consumePowChallenge(db, "pow")).toBe(false);
  });

  it("see the rows once they are committed", async () => {
    const other = openTransaction("commit");
    await other.written;
    const read = ids(db);
    await other.finish();
    expect(await read).toEqual(["inside"]);
  });
});

describe("SQLite: statements inside a transaction", () => {
  it("run in it even through the outer handle, and see their own writes", async () => {
    await withTx(db, async () => {
      await add(db, "inside");
      expect(await ids(db)).toEqual(["inside"]);
    });
  });

  it("started there but outliving it no longer belong to it", async () => {
    const release = Promise.withResolvers<void>();
    let late: Promise<unknown> | undefined;
    await withTx(db, async () => {
      late = release.promise.then(() => withTx(db, (tx) => add(tx, "late")));
    });
    const other = openTransaction("abort");
    await other.written;
    release.resolve();
    await new Promise((resolve) => setTimeout(resolve, 5));
    await other.finish();
    await late;
    expect(await ids(db)).toEqual(["late"]);
  });
});
