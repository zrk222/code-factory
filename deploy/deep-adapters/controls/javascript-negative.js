function sqlSafe(req, db) {
  const value = req.params.name;
  // ok: javascript.request-sql-injection
  db.query("SELECT * FROM users WHERE name=?", [value]);
}
