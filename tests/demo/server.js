/**
 * Local Test Server for CSP Builder Playground
 * Runs on http://localhost:8080
 */

import http from 'http';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = 8080;
const HTML_FILE = path.join(__dirname, 'demo-site.html');

const server = http.createServer((req, res) => {
  if (req.url === '/' || req.url === '/index.html') {
    fs.readFile(HTML_FILE, 'utf8', (err, data) => {
      if (err) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('Error loading demo page');
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache, no-store, must-revalidate',
      });
      res.end(data);
    });
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
  }
});

server.listen(PORT, () => {
  console.log('====================================================');
  console.log(`🛡️  CSP Builder Test Playground running at:`);
  console.log(`👉  http://localhost:${PORT}`);
  console.log('====================================================');
  console.log('Instructions:');
  console.log('1. Load the unpacked extension in chrome://extensions');
  console.log(`2. Open http://localhost:${PORT} in Chrome`);
  console.log('3. Open DevTools (F12) -> CSP Builder tab');
  console.log('4. Toggle ON and test Observe, Rewrite, or Build mode!');
  console.log('Press Ctrl+C to stop the server.');
});
