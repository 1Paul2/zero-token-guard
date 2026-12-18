const table = "audit_log";

export async function latest(db: Pool, user: string) {
  return db.query(`SELECT * FROM ${table} WHERE user_id = '${user}'`);
}
