export async function findUser(db: Pool, id: string) {
  return db.query(`SELECT * FROM users WHERE id = '${id}'`);
}
