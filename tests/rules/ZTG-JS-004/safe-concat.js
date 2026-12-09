function find(ids, descending) {
  let sql = 'SELECT id, name FROM users ' +
    'WHERE id IN (' + ids.map(() => '?').join(', ') + ')';
  sql += ' ORDER BY name ' + (descending ? 'DESC' : 'ASC');
  return db.query(sql, ids);
}
