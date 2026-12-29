// The Go embed must resolve before Wails can read the service methods.
const fs = require('node:fs');
fs.mkdirSync('tests/dist/profile', { recursive: true });
fs.closeSync(fs.openSync('tests/dist/profile/index.html', 'a'));
