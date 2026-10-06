// File A: HTTP Controller Entrypoint
const express = require('express');
const { searchUsersService } = require('./service');
const router = express.Router();

router.get('/search', async (req, res) => {
  // SOURCE: Express query parameter
  const term = req.query.q;
  const results = await searchUsersService(term);
  res.json(results);
});

module.exports = router;
