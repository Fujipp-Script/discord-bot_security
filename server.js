// server.js — Minimal HTTP server for Azure healthcheck/keep-alive
const express = require('express');
const app = express();

app.get('/', (_req, res) => res.status(200).send('OK'));
app.get('/healthz', (_req, res) => res.status(200).json({ ok: true, ts: Date.now() }));

// Azure will inject PORT; fallback 3000 for local dev
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🛰️  HTTP server listening on :${PORT}`);
});

module.exports = app;
