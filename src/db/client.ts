import { Database } from "bun:sqlite";
import { MIGRATIONS } from "./schema";

export type DbOptions = {
  filename?: string;
};

export function createDatabase(options: DbOptions = {}): Database {
  const db = new Database(options.filename ?? "fleetgner.sqlite", {
    create: true,
    strict: true,
  });
  db.exec("PRAGMA foreign_keys = ON;");

  for (const migration of MIGRATIONS) {
    db.exec(migration);
  }

  return db;
}
