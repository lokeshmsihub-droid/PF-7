// Semantic Test Fixture: Cross-Function Taint Flow
// Tests: source -> function A -> function B -> sink

const express = require('express');
const { Client } = require('pg');
const router = express.Router();
const client = new Client();

function executeRawUserQuery(sql) {
  // Function B: Sink site
  return client.query(sql); // SINK: SNK-SQL-RAW
}

function buildUserQuery(id) {
  // Function A: String concatenation propagator
  const sql = `SELECT * FROM users WHERE id = '${id}'`; // PROP-STRCAT
  return executeRawUserQuery(sql); // PROP-CALLS
}

router.get('/user', async (req, res) => {
  const userId = req.query.id; // SOURCE: SRC-HTTP-JS
  const result = await buildUserQuery(userId); // PROP-CALLS & PROP-RETURNS
  res.json(result.rows);
});
