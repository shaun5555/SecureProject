function lookup(db, name) {
  return db.query('SELECT id FROM staff WHERE name = $1', [name]);
}
