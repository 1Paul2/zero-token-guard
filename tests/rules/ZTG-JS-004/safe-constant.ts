const table = "audit_log";
const LIMIT = 50;

export async function latest(db: Pool, user: string) {
  return db.query(`SELECT * FROM ${table} WHERE user_id = $1 LIMIT ${LIMIT}`, [user]);
}
