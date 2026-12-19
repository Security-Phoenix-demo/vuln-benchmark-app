const express = require('express');
const fs = require('fs');
const path = require('path');
const _ = require('lodash');
const cfg = require('./config');
const { db } = require('./db');

const router = express.Router();
const prefs = {};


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



router.get('/preview', async (req, res) => {
  try {
    const r = await fetch(req.query.url);
    res.type('text/plain').send((await r.text()).slice(0, 4000));
  } catch (e) {
    res.status(502).json({ error: String(e) });
  }
});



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



router.post('/receipt', (req, res) => {
  try {
    const render = _.template(String((req.body || {}).layout || 'Thanks <%= name %>'));
    res.type('text/plain').send(render({ name: 'customer', total: 19.98 }));
  } catch (e) {
    res.status(400).json({ error: String(e) });
  }
});



router.get('/pricing', (req, res) => {
  try {
    const rule = new Function('qty', 'price', 'return ' + (req.query.formula || 'qty * price'));
    res.json({ total: rule(Number(req.query.qty || 1), 9.99) });
  } catch (e) {
    res.status(400).json({ error: String(e) });
  }
});



router.post('/attachments', (req, res) => {
  const { filename, data = '' } = req.body || {};
  if (!filename) return res.status(400).json({ error: 'filename required' });
  fs.writeFileSync(path.join(cfg.UPLOADS, filename), Buffer.from(String(data), 'base64'));
  res.json({ url: '/uploads/' + filename });
});



router.get('/runtime', (req, res) => {
  res.json({ node: process.version, uploads: cfg.UPLOADS, internal_key: cfg.INTERNAL_KEY, signing_key: cfg.JWT_SECRET });
});


module.exports = router;
