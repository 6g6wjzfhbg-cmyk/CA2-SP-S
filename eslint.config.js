// ESLint setup using the security plugin. For each rule we decide if it
// should FAIL the build (error) or just show a note (warn). We checked
// each rule against this project before deciding which one to use - the
// full numbers are in the CA2 report, this file just has the short
// version.
const pluginSecurity = require('eslint-plugin-security');

module.exports = [
  pluginSecurity.configs.recommended,
  {
    rules: {
      // This one actually found the real command-injection bug in
      // /export and did not raise any false alarms anywhere else in the
      // project, so it blocks the build if it fires again.
      'security/detect-child-process': 'error',

      // We have not seen these two happen in this project yet, but if
      // they ever did it would be a serious bug, so these also block
      // the build.
      'security/detect-eval-with-expression': 'error',
      'security/detect-non-literal-regexp': 'error',

      // This rule fired 5 times on our code and all 5 times it was
      // wrong (just a file path built from __dirname, nothing a user
      // typed). Because it is wrong so often here we only show it as a
      // warning, we do not fail the build on it.
      'security/detect-non-literal-fs-filename': 'warn',

      // This one fired 4 times, and only 1 of those was a real problem
      // (the req.body[k] line from the mass-assignment bug), the other
      // 3 were just normal array[i] loops. Still useful to look at, but
      // not reliable enough to fail the build on its own.
      'security/detect-object-injection': 'warn',
    },
  },
  {
    // The test files do a couple of things (like building a db path
    // from an env var) that are completely fine in test code, so we
    // turn the noisy rule off just for the tests/ folder.
    files: ['tests/**/*.js'],
    rules: {
      'security/detect-object-injection': 'off',
      'security/detect-non-literal-fs-filename': 'off',
    },
  },
];
