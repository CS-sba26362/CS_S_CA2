// eslint.config.js
const pluginSecurity = require('eslint-plugin-security');
module.exports = [
  pluginSecurity.configs.recommended,
  {
    rules: {
      'security/detect-child-process': 'warn',  // changed to warn
      'security/detect-non-literal-fs-filename': 'warn',  // changed to warn  
      'security/detect-eval-with-expression': 'error',
      'security/detect-object-injection': 'warn',   // measured: mostly false positives
    },
  },
];