const {execFile} = require('node:child_process');
function display(label) { return execFile('echo', [label], {shell: false}); }
