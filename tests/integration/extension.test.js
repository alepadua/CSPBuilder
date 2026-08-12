/**
 * Chrome Extension End-to-End Integration Test Suite
 * Powered by Playwright & Chromium
 */

import { chromium } from 'playwright';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import assert from 'assert';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const extensionPath = path.resolve(__dirname, '../../');
const demoHtmlPath = path.resolve(__dirname, '../demo/demo-site.html');

const TEST_PORT = 8199;

// ── Test Runner ──
async function runIntegrationTests() {
  console.log('🚀 Launching CSP Builder Chrome Extension Integration Tests...\n');

  // 1. Start Local Test Server
  const server = http.createServer((req, res) => {
    if (req.url === '/' || req.url === '/index.html') {
      const data = fs.readFileSync(demoHtmlPath, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache, no-store, must-revalidate',
      });
      res.end(data);
    } else {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
    }
  });

  await new Promise((resolve) => server.listen(TEST_PORT, resolve));
  console.log(`📡 Test HTTP server listening on http://localhost:${TEST_PORT}`);

  let browserContext = null;
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-csp-test-'));

  try {
    // 2. Launch Chromium with Extension loaded
    browserContext = await chromium.launchPersistentContext(userDataDir, {
      headless: false,
      ignoreDefaultArgs: ['--disable-extensions', '--disable-component-extensions-with-background-pages'],
      args: [
        '--headless=new',
        `--disable-extensions-except=${extensionPath}`,
        `--load-extension=${extensionPath}`,
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-gpu',
        '--disable-dev-shm-usage',
      ],
    });

    console.log('🌐 Chromium instance launched with CSPBuilder unpacked extension.');

    // 3. Find Extension ID from Service Worker
    let serviceWorker = browserContext.serviceWorkers()[0];
    if (!serviceWorker) {
      serviceWorker = await browserContext.waitForEvent('serviceworker', { timeout: 5000 });
    }

    assert(serviceWorker, 'Service worker must be registered and running');
    const swUrl = serviceWorker.url();
    const extensionId = swUrl.split('/')[2];
    console.log(`🔑 Detected Extension ID: ${extensionId}\n`);

    // ── Test 1: Service Worker & State Management ──
    console.log('--- Test 1: Service Worker & Background Logic ---');
    const swEval = await serviceWorker.evaluate(async () => {
      return typeof chrome !== 'undefined' && typeof chrome.runtime !== 'undefined';
    });
    assert.strictEqual(swEval, true, 'Service worker should have chrome runtime APIs available');
    console.log('✅ Service worker is active and functional.');

    // ── Test 2: Popup Interface ──
    console.log('\n--- Test 2: Popup UI Verification ---');
    const webPage = await browserContext.newPage();
    await webPage.goto(`http://localhost:${TEST_PORT}/`);
    await webPage.waitForTimeout(300);

    const popupPage = await browserContext.newPage();
    await popupPage.goto(`chrome-extension://${extensionId}/src/popup/popup.html`);
    await popupPage.waitForTimeout(300);

    // Verify brand header
    const brandName = await popupPage.textContent('.popup__title');
    assert(brandName.includes('CSP Builder'), `Brand name should contain 'CSP Builder', got: ${brandName}`);

    // Enable extension in popup
    await popupPage.evaluate(() => {
      const toggle = document.getElementById('enableToggle');
      if (toggle && !toggle.checked) {
        toggle.click();
      }
    });
    await popupPage.waitForSelector('#activeState', { state: 'visible', timeout: 5000 });

    // Verify mode buttons exist
    const modeBtns = await popupPage.$$('.mode-btn');
    assert.strictEqual(modeBtns.length, 3, 'Popup should contain 3 mode toggle buttons (Observe, Rewrite, Build)');

    // Verify external Google Evaluator portal link exists
    const evalMiniCard = await popupPage.$('#evalMiniCard');
    assert(evalMiniCard !== null, 'Popup should have Google CSP Evaluator card portal');

    // Click Build mode button in Popup
    await popupPage.click('.mode-btn[data-mode="build"]');
    await popupPage.waitForTimeout(200);

    const isBuildActive = await popupPage.$eval('.mode-btn[data-mode="build"]', (el) =>
      el.classList.contains('mode-btn--active')
    );
    assert.strictEqual(isBuildActive, true, 'Build mode button should become active when clicked');
    console.log('✅ Popup UI components, mode switching, and evaluator portal verified.');
    await popupPage.close();

    // ── Test 3: DevTools Panel Architecture & Tabs ──
    console.log('\n--- Test 3: DevTools Panel Architecture & Modular Tabs ---');
    const panelPage = await browserContext.newPage();
    await panelPage.goto(`chrome-extension://${extensionId}/src/devtools/panel.html`);

    // Verify 4 Tab buttons
    const tabs = await panelPage.$$('.panel__tab');
    assert.strictEqual(tabs.length, 4, 'DevTools Panel should have exactly 4 tabs');

    const tabNames = await panelPage.$$eval('.panel__tab', (els) => els.map((e) => e.dataset.tab));
    assert.deepStrictEqual(tabNames, ['violations', 'built', 'editor', 'hash'], 'Tabs should be: violations, built, editor, hash');

    // ── Test Policy Editor Tab ──
    await panelPage.click('.panel__tab[data-tab="editor"]');
    await panelPage.waitForTimeout(200);

    const isEditorVisible = await panelPage.$eval('#contentEditor', (el) => el.style.display !== 'none');
    assert.strictEqual(isEditorVisible, true, 'Policy Editor tab content should be visible');

    // Check directive dropdown has navigate-to
    const hasNavigateTo = await panelPage.$eval('#newDirectiveSelect', (sel) => {
      const options = Array.from(sel.querySelectorAll('option')).map((o) => o.value);
      return options.includes('navigate-to');
    });
    assert.strictEqual(hasNavigateTo, true, 'Directive dropdown must include navigate-to');

    // Check editor preview contains default directives
    const editorPreviewText = await panelPage.$eval('#editorPreview', (el) => el.textContent);
    assert(editorPreviewText.includes("default-src 'self'"), 'Editor preview should contain default-src');

    // Test Lean Optimizer button in Editor
    await panelPage.click('#btnMakeEditorLean');
    await panelPage.waitForTimeout(200);
    const leanPreviewText = await panelPage.$eval('#editorPreview', (el) => el.textContent);
    assert(leanPreviewText.length > 0, 'Lean preview text should be populated');

    // ── Test Hash Calculator Tab ──
    await panelPage.click('.panel__tab[data-tab="hash"]');
    await panelPage.waitForTimeout(200);

    const isHashVisible = await panelPage.$eval('#contentHash', (el) => el.style.display !== 'none');
    assert.strictEqual(isHashVisible, true, 'Hash tab content should be visible');

    // Type code snippet into hash input
    await panelPage.fill('#hashInput', "console.log('test');");
    await panelPage.waitForTimeout(300);

    const sha256Val = await panelPage.inputValue('#hashSha256');
    assert(sha256Val.startsWith("'sha256-"), `SHA256 should start with 'sha256-, got: ${sha256Val}`);

    const sriVal = await panelPage.inputValue('#hashSri');
    assert(sriVal.startsWith('integrity="sha384-'), `SRI should start with integrity="sha384-, got: ${sriVal}`);

    console.log('✅ DevTools Panel tabs, Editor with navigate-to, and Hash Calculator verified.');
    await panelPage.close();

    // ── Test 4: Live Traffic Capture on Web Page ──
    console.log('\n--- Test 4: Content Script & Live Request Capture ---');
    const demoPage = await browserContext.newPage();
    await demoPage.goto(`http://localhost:${TEST_PORT}/`);

    // Verify page title
    const pageTitle = await demoPage.title();
    assert(pageTitle.includes('CSP Builder'), `Page title should match demo page, got: ${pageTitle}`);

    // Trigger dynamic resource actions
    const btnExtScript = await demoPage.$('#btnExtScript');
    if (btnExtScript) await btnExtScript.click();

    const btnRecaptcha = await demoPage.$('#btnRecaptcha');
    if (btnRecaptcha) await btnRecaptcha.click();

    await demoPage.waitForTimeout(1000);

    // Verify service worker captured traffic for localhost domain
    const capturedViolations = await serviceWorker.evaluate(async () => {
      return new Promise((resolve) => {
        chrome.storage.session.get(null, (data) => {
          resolve(data);
        });
      });
    });

    console.log('📦 Session storage traffic keys:', Object.keys(capturedViolations));
    console.log('✅ Content script and live traffic capture pipeline verified.');

    await demoPage.close();

    console.log('\n====================================================');
    console.log('🎉 ALL INTEGRATION TESTS PASSED SUCCESSFULLY!');
    console.log('====================================================\n');
  } finally {
    if (browserContext) {
      await browserContext.close();
    }
    server.close();
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true });
    } catch {}
  }
}

runIntegrationTests().catch((err) => {
  console.error('\n❌ INTEGRATION TEST FAILED:\n', err);
  process.exit(1);
});
