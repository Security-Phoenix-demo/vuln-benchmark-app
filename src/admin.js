const express = require('express');
const fs = require('fs');
const path = require('path');
const { db } = require('./db');
const cfg = require('./config');

const router = express.Router();
const settings = {};

// BENCH-FLAW-BEGIN id=C1 cwe=CWE-89 group=C issue=none title="Table name from request"
router.get('/export', (req, res) => {
  try {
    res.json(db.prepare('SELECT * FROM ' + req.query.table).all());
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});

// BENCH-FLAW-END id=C1
// BENCH-FLAW-BEGIN id=C2 cwe=CWE-22 group=C issue=none title="Log file path from request"
router.get('/logs', (req, res) => {
  try {
    res.type('text/plain').send(fs.readFileSync(path.join(cfg.LOGS, String(req.query.file || 'app.log')), 'utf8'));
  } catch (e) {
    res.status(404).json({ error: 'not found' });
  }
});

// BENCH-FLAW-END id=C2
// BENCH-FLAW-BEGIN id=C3 cwe=CWE-94 group=C issue=none title="Template compiled from request"
router.post('/report', (req, res) => {
  try {
    const fn = new Function('name', 'return `' + String((req.body || {}).template || 'Hi ${name}') + '`');
    res.type('text/plain').send(fn('admin'));
  } catch (e) {
    res.status(400).json({ error: String(e) });
  }
});

// BENCH-FLAW-END id=C3
// BENCH-FLAW-BEGIN id=C4 cwe=CWE-94 group=C issue=none title="Module loaded by name"
router.post('/plugins/load', (req, res) => {
  try {
    const mod = require(path.join(cfg.UPLOADS, path.basename(String(req.query.name))));
    res.json({ loaded: true, exports: Object.keys(mod || {}) });
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});

// BENCH-FLAW-END id=C4
// BENCH-FLAW-BEGIN id=C5 cwe=CWE-79 group=C issue=none title="Audit rows rendered as markup"
router.get('/audit', (req, res) => {
  const rows = db.prepare('SELECT msg FROM audit ORDER BY id DESC LIMIT 50').all();
  res.type('html').send(`<h1>Audit</h1><ul>${rows.map((r) => `<li>${r.msg}</li>`).join('')}</ul>`);
});

// BENCH-FLAW-END id=C5
// BENCH-FLAW-BEGIN id=C6 cwe=CWE-73 group=C issue=none title="Write destination from request"
router.post('/backup', (req, res) => {
  try {
    fs.writeFileSync(String(req.query.dest), JSON.stringify(db.prepare('SELECT * FROM products').all()));
    res.json({ written: req.query.dest });
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});

// BENCH-FLAW-END id=C6
// BENCH-FLAW-BEGIN id=C7 cwe=CWE-918 group=C issue=none title="Webhook call to caller URL"
router.post('/webhook', async (req, res) => {
  try {
    const r = await fetch(String(req.query.url), { method: 'POST' });
    res.json({ status: r.status, body: (await r.text()).slice(0, 2000) });
  } catch (e) {
    res.status(502).json({ error: String(e) });
  }
});

// BENCH-FLAW-END id=C7
// BENCH-FLAW-BEGIN id=C10 cwe=CWE-1321 group=C issue=none title="Recursive merge of request body"
function merge(target, src) {
  for (const k of Object.keys(src)) {
    if (src[k] && typeof src[k] === 'object') {
      if (!target[k]) target[k] = {};
      merge(target[k], src[k]);
    } else target[k] = src[k];
  }
  return target;
}
router.post('/settings', (req, res) => {
  merge(settings, JSON.parse(JSON.stringify(req.body || {})));
  res.json({ settings, polluted: ({}).isAdminEverywhere === true });
});

// BENCH-FLAW-END id=C10
module.exports = router;
