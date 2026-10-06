// Test Fixture: APP-SQLI-001 (Negative Case - Static Safe Query - MUST NOT Trigger)
const express = require('express');
const { Client } = require('pg');
const router = express.Router();
const client = new Client();

router.get('/health', async (req, res) => {
  const sql = 'SELECT 1 AS status';
  const data = await client.query(sql);
  res.json(data.rows);
});
