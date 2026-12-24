const path = require('path');
globalThis.jsyaml = require('../js/lib/js-yaml.min.js');
['core/model', 'core/fields', 'core/sigma', 'core/query', 'core/explain', 'core/regex', 'core/splrun', 'core/logs', 'core/decode', 'core/url', 'core/mail', 'core/hash', 'core/scripts', 'core/formats', 'core/posh', 'data/events', 'core/case', 'data/guides', 'core/malware', 'data/rules', 'data/scripts', 'data/practice', 'data/labs', 'core/grade', 'data/cheats'].forEach(f => {
  try { require(path.join('..', 'js', f + '.js')); } catch (e) { if (e.code !== 'MODULE_NOT_FOUND') throw e; if (process.env.STRICT) throw e; }
});
module.exports = globalThis.CF;
