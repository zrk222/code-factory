function sqlBad(req, db) {
  const value = req.params.name;
  const query = "SELECT * FROM users WHERE name='" + value + "'";
  // ruleid: javascript.request-sql-injection
  db.query(query);
}
