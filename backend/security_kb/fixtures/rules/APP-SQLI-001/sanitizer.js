// Test Fixture: APP-SQLI-001 (Sanitizer Case - Parameterized Binding - MUST NOT Trigger)
const express = require('express');
const { Client } = require('pg');
const router = express.Router();
const client = new Client();

router.get('/user', async (req, res) => {
  const userId = req.query.id; // SOURCE: SRC-HTTP-JS
  const sql = 'SELECT * FROM users WHERE id = $1'; // PARAMETERIZED
  const data = await client.query(sql, [userId]); // SANITIZED: SAN-SQL-PARAM
  res.json(data.rows);
});
