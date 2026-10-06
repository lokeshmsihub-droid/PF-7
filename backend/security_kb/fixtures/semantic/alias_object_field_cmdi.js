// Semantic Test Fixture: Aliasing & Object Field Destructuring
// Tests: req.body.payload.target -> hostAlias -> exec

const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use(express.json());

app.post('/diagnostics', (req, res) => {
  // SOURCE: SRC-HTTP-JS
  const body = req.body;
  // PROP-OBJPROP: Nested property extraction
  const targetHost = body.diagnostics?.target;
  // PROP-ASSIGN: Multi-variable aliasing
  const aliasOne = targetHost;
  const aliasTwo = aliasOne;

  // SINK: SNK-CMD-EXEC
  exec(`ping -c 1 ${aliasTwo}`, (err, stdout) => {
    res.send(stdout);
  });
});
