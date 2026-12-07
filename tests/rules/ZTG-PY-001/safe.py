def find_user(cursor, username, only_active):
    cursor.execute("SELECT * FROM users WHERE name = %s", (username,))
    clause = "AND active = 1" if only_active else ""
    cursor.execute(f"SELECT * FROM users WHERE name = ? {clause}", [username])
    table = "users"
    cursor.execute("SELECT count(*) FROM " + table)
    print(f"looked up {username}")  # not SQL, not executed
