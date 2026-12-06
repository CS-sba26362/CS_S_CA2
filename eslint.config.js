// eslint.config.js
const pluginSecurity = require('eslint-plugin-security');
module.exports = [
  pluginSecurity.configs.recommended,
  {
    rules: {
      'security/detect-child-process': 'warn',
      'security/detect-non-literal-fs-filename': 'warn',  
      'security/detect-eval-with-expression': 'error',
      'security/detect-object-injection': 'warn',   // measured: mostly false positives
    },
  },
];