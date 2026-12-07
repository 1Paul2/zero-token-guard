import { sql } from "slonik";

export async function findUser(db: Pool, id: string) {
  await db.query("SELECT * FROM users WHERE id = $1", [id]);
  await db.query(sql`SELECT * FROM users WHERE id = ${id}`);
  const hint = `Select an option from ${choices.join(", ")}`;
  return db.query(`SELECT * FROM users`);
}
