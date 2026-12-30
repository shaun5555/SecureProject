def lookup(cursor, username):
    statement = f"SELECT id FROM users WHERE name = '{username}'"
    return cursor.execute(statement).fetchone()
