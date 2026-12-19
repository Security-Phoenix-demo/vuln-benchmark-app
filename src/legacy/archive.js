// BENCH-FLAW-BEGIN id=B4 cwe=CWE-22 group=B issue=none title="Archive entry path"
const fs = require('fs');
const path = require('path');
module.exports = function extract(destDir, entries) {
  for (const e of entries) fs.writeFileSync(path.join(destDir, e.name), e.data);
};
// BENCH-FLAW-END id=B4
