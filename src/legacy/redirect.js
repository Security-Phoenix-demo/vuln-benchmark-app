// BENCH-FLAW-BEGIN id=B6 cwe=CWE-601 group=B issue=none title="Redirect target from request"
module.exports = function redirect(req, res) {
  res.redirect(req.query.next);
};
// BENCH-FLAW-END id=B6
