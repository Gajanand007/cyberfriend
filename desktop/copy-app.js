/* Copies the browser version into desktop/app, so the installer always holds the same code. */
const fs = require('fs'), path = require('path'), from = path.join(__dirname, '..'), to = path.join(__dirname, 'app');
fs.rmSync(to, { recursive: true, force: true });
for (const f of ['index.html', 'README.md', 'LICENSE', 'THIRD-PARTY.md', 'css', 'js']) fs.cpSync(path.join(from, f), path.join(to, f), { recursive: true });
