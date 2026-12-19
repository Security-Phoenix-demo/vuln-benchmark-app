// BENCH-FLAW-BEGIN id=B1 cwe=CWE-89 group=B issue=none title="Query built from arguments"
const { db } = require('../db');
module.exports = function legacyLogin(user, pass) {
  return db.prepare(`SELECT * FROM users WHERE username='${user}' AND password='${pass}'`).get();
};
// BENCH-FLAW-END id=B1
