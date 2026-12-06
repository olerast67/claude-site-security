import Database from "better-sqlite3";

const db = new Database(process.env.DB_PATH ?? "data/app.sqlite");

export function listPosts() {
  return db.prepare("SELECT id, body FROM posts WHERE published = ?").all(1);
}
