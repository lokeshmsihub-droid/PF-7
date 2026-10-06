// File C: Database Repository Layer
const { Client } = require('pg');
const client = new Client();

async function findUsersInDb(queryValue) {
  // SINK: SNK-SQL-RAW via string concatenation across multiple files
  const sql = `SELECT * FROM users WHERE name LIKE '%${queryValue}%'`;
  const result = await client.query(sql);
  return result.rows;
}

module.exports = { findUsersInDb };
