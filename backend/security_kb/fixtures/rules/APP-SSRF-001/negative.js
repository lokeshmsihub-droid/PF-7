// Negative: Hardcoded static endpoint
const express = require('express');
const app = express();

app.get('/status', async (req, res) => {
  const response = await fetch('https://api.github.com/zen');
  const data = await response.text();
  res.send(data);
});
