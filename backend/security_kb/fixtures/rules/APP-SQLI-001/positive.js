// Test Fixture: APP-SQLI-001 (Positive Case - MUST Trigger Finding)
const express = require('express');
const { Client } = require('pg');
const router = express.Router();
const client = new Client();

router.get('/user', async (req, res) => {
  const userId = req.query.id; // SOURCE: SRC-HTTP-JS
  const sql = `SELECT * FROM users WHERE id = '${userId}'`; // STRING CONCAT
  const data = await client.query(sql); // SINK: SNK-SQL-RAW
  res.json(data.rows);
});
