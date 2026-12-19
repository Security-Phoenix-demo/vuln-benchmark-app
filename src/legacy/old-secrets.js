// BENCH-FLAW-BEGIN id=B10 cwe=CWE-798 group=B issue=none title="Embedded credentials"
module.exports = {
  AWS_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE',
  AWS_SECRET_ACCESS_KEY: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
  DB_PASSWORD: 'Sup3rSecretLegacyPassw0rd!',
};
// BENCH-FLAW-END id=B10
