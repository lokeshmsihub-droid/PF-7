// Positive: User input directly used in fetch URL
const express = require('express');
const app = express();

app.get('/proxy', async (req, res) => {
  const target = req.query.url;
  const response = await fetch(target);
  const data = await response.text();
  res.send(data);
});
