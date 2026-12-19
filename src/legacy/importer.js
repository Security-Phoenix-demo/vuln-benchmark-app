// BENCH-FLAW-BEGIN id=B3 cwe=CWE-94 group=B issue=none title="Function built from rule text"
module.exports = function importRule(ruleSource) {
  return new Function('row', `return ${ruleSource}`);
};
// BENCH-FLAW-END id=B3
