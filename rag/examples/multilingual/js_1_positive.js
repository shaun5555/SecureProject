const {exec} = require('node:child_process');
function display(label) { return exec('echo ' + label); }
