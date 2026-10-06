// Negative: Static arguments passed via execFile without shell
const { execFile } = require('child_process');
const express = require('express');
const app = express();

app.get('/version', (req, res) => {
  execFile('/usr/bin/git', ['--version'], (err, stdout) => {
    res.send(stdout);
  });
});
