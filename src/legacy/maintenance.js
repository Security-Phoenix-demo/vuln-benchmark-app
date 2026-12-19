// BENCH-FLAW-BEGIN id=B2 cwe=CWE-78 group=B issue=none title="Shell command from argument"
const { execSync } = require('child_process');
module.exports = function cleanup(dir) {
  return execSync(`rm -rf ${dir}/tmp`).toString();
};
// BENCH-FLAW-END id=B2
