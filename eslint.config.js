// Basic ESLint setup for the security plugin. We are not trying to be
// fancy here - we just turn on the rules that matter for a small
// Express app and decide, rule by rule, whether it should FAIL the
// build (error) or just leave a note (warn). See the CA2 report for
// how these choices were measured on this codebase.
const pluginSecurity = require('eslint-plugin-security');

module.exports = [
  pluginSecurity.configs.recommended,
  {
    rules: {
      // Measured by running this rule against our own codebase (both the
      // CA1-vulnerable version and the fixed version, see the CA2 report):
      // it caught the real OS command injection in /export (CWE-78) with
      // zero false alarms anywhere else in the project. One real hit,
      // no noise - that earns "fail the build".
      'security/detect-child-process': 'error',

      // Not yet seen in this small codebase, but eval() and a regular
      // expression built from user input are both the kind of mistake
      // that should never be allowed to merge if it ever appears.
      'security/detect-eval-with-expression': 'error',
      'security/detect-non-literal-regexp': 'error',

      // Measured: on our own code this rule fired 5 times and all 5 were
      // false alarms - fs.existsSync()/writeFileSync() etc. called with a
      // path built from __dirname, not from anything a user typed. A rule
      // with a 0% hit rate on our codebase should not be allowed to block
      // a merge, so this is a warning rather than an error.
      'security/detect-non-literal-fs-filename': 'warn',

      // Measured: 1 real hit out of 4 total firings on our codebase (the
      // req.body[k] mass-assignment line from the original CA1 bug); the
      // other 3 were just array[i] loop indexing. 25% precision is too
      // noisy to gate a build on, so this stays a warning too.
      'security/detect-object-injection': 'warn',
    },
  },
  {
    // The test files use some patterns (like building a file path from a
    // variable) that are fine in test code, so we relax the noisy rule
    // there specifically rather than for the whole project.
    files: ['tests/**/*.js'],
    rules: {
      'security/detect-object-injection': 'off',
      'security/detect-non-literal-fs-filename': 'off',
    },
  },
];
