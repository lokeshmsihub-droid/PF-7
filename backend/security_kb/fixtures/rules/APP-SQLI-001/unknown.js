// Test Fixture: APP-SQLI-001 (Unknown Case - Obfuscated / Opaque Flow - MUST Yield UNKNOWN state)
const express = require('express');
const { Client } = require('pg');
const router = express.Router();
const client = new Client();
const externalLibrary = require('external-crypto-transform');

router.get('/dynamic', async (req, res) => {
  const untrusted = req.query.payload;
  // External black-box transformation across module boundary
  const transformed = externalLibrary.opaqueTransform(untrusted);
  const data = await client.query(transformed);
  res.json(data.rows);
});
