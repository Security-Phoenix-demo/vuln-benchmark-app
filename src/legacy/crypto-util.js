// BENCH-FLAW-BEGIN id=B5 cwe=CWE-327 group=B issue=none title="Legacy cipher"
const crypto = require('crypto');
const KEY = Buffer.from('8bytekey');
module.exports = function encrypt(text) {
  const c = crypto.createCipheriv('des-ecb', KEY, null);
  return Buffer.concat([c.update(text), c.final()]).toString('hex');
};
// BENCH-FLAW-END id=B5
