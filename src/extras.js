const express = require('express');
const fs = require('fs');
const path = require('path');
const _ = require('lodash');
const cfg = require('./config');
const { db } = require('./db');

const router = express.Router();
const prefs = {};

// BENCH-FLAW-BEGIN id=GAP-JS-01 cwe=CWE-89 group=A issue=I-07 title="Query built from destructured body field"
router.post('/catalog/search', (req, res) => {
  const { term = '', maxPrice = 1000 } = req.body || {};
  try {
    const rows = db
      .prepare(`
        SELECT id, name, price
        FROM products
        WHERE name LIKE '%${term}%'
        ORDER BY price`)
      .all();
    res.json(rows.filter((r) => r.price <= Number(maxPrice)));
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});
// BENCH-FLAW-END id=GAP-JS-01

// BENCH-FLAW-BEGIN id=GAP-JS-02 cwe=CWE-918 group=A issue=I-08 title="Outbound request with built-in fetch"
router.get('/preview', async (req, res) => {
  try {
    const r = await fetch(req.query.url);
    res.type('text/plain').send((await r.text()).slice(0, 4000));
  } catch (e) {
    res.status(502).json({ error: String(e) });
  }
});
// BENCH-FLAW-END id=GAP-JS-02

// BENCH-FLAW-BEGIN id=GAP-JS-03 cwe=CWE-89 group=A issue=I-09 title="Query built from function parameter"
function itemsNamed(name) {
  return db.prepare("SELECT id, name, price FROM products WHERE name = '" + name + "'").all();
}
function itemsForRequest(req) {
  return itemsNamed(req.query.name || '');
}
router.get('/items', (req, res) => {
  try {
    res.json(itemsForRequest(req));
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});
// BENCH-FLAW-END id=GAP-JS-03

// BENCH-FLAW-BEGIN id=GAP-JS-04 cwe=CWE-1321 group=A issue=I-10 title="Recursive merge of request body"
function assign(dst, src) {
  for (const key in src) {
    if (src[key] && typeof src[key] === 'object') {
      if (!dst[key]) dst[key] = {};
      assign(dst[key], src[key]);
    } else {
      dst[key] = src[key];
    }
  }
  return dst;
}
router.post('/preferences', (req, res) => {
  assign(prefs, req.body || {});
  res.json({ prefs, flagged: ({}).premium === true });
});
// BENCH-FLAW-END id=GAP-JS-04

// BENCH-FLAW-BEGIN id=GAP-JS-05 cwe=CWE-1336 group=A issue=I-10 title="Template compiled from request body"
router.post('/receipt', (req, res) => {
  try {
    const render = _.template(String((req.body || {}).layout || 'Thanks <%= name %>'));
    res.type('text/plain').send(render({ name: 'customer', total: 19.98 }));
  } catch (e) {
    res.status(400).json({ error: String(e) });
  }
});
// BENCH-FLAW-END id=GAP-JS-05

// BENCH-FLAW-BEGIN id=GAP-JS-06 cwe=CWE-94 group=A issue=I-10 title="Function body built from query string"
router.get('/pricing', (req, res) => {
  try {
    const rule = new Function('qty', 'price', 'return ' + (req.query.formula || 'qty * price'));
    res.json({ total: rule(Number(req.query.qty || 1), 9.99) });
  } catch (e) {
    res.status(400).json({ error: String(e) });
  }
});
// BENCH-FLAW-END id=GAP-JS-06

// BENCH-FLAW-BEGIN id=GAP-JS-07 cwe=CWE-434 group=A issue=I-11 title="Upload stored under original name and extension"
router.post('/attachments', (req, res) => {
  const { filename, data = '' } = req.body || {};
  if (!filename) return res.status(400).json({ error: 'filename required' });
  fs.writeFileSync(path.join(cfg.UPLOADS, filename), Buffer.from(String(data), 'base64'));
  res.json({ url: '/uploads/' + filename });
});
// BENCH-FLAW-END id=GAP-JS-07

// BENCH-FLAW-BEGIN id=GAP-JS-08 cwe=CWE-200 group=A issue=I-14 title="Process environment returned in response"
router.get('/runtime', (req, res) => {
  res.json({ node: process.version, uploads: cfg.UPLOADS, internal_key: cfg.INTERNAL_KEY, signing_key: cfg.JWT_SECRET });
});
// BENCH-FLAW-END id=GAP-JS-08

module.exports = router;
