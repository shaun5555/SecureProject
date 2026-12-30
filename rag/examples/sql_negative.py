def lookup(cursor, username):
    return cursor.execute("SELECT id FROM users WHERE name = ?", (username,)).fetchone()
