"""SQL injection: the user's input becomes part of the query text.

Fix: pass the value as a parameter, never inside the SQL string:
    cursor.execute("SELECT id, name FROM users WHERE name = ?", (name,))
"""

import sqlite3


def find_user(name):
    connection = sqlite3.connect("app.db")
    cursor = connection.cursor()
    cursor.execute(f"SELECT id, name FROM users WHERE name = '{name}'")  # expected: ZTG-PY-001
    return cursor.fetchall()
