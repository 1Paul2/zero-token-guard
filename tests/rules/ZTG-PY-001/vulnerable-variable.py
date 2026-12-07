def search(cursor, term, order):
    query = "SELECT * FROM products WHERE name LIKE '%" + term + "%'"
    query += " ORDER BY " + order
    cursor.execute(query)
