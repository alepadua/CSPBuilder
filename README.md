# CSP Builder — Chrome Extension (Manifest V3)

> Build, test, debug, and audit Content Security Policy headers directly in your browser. Complete local workbench with Observe, Rewrite, Auto-Build modes, and seamless [Google CSP Evaluator](https://csp-evaluator.withgoogle.com/) integration.

---

## 🌟 Modes of Operation

### 🔵 Observe Mode
Leave the site's own CSP enforcing as-is and stream every violation into the popup and DevTools panel in real-time. The fastest way to map what your current policy breaks.

### 🟡 Rewrite Mode  
Replace the site's CSP headers with your candidate policy on the fly using `declarativeNetRequest`. Choose Enforce or Report-Only, auto-reload the page, and validate against real traffic.

### 🟢 Build Mode
Starts with a strict baseline policy. Navigate the site as a user would — the extension automatically captures live network requests and DOM resources, processes violations, and assembles a production-ready policy you can export to Nginx, Caddy, Next.js, Express/Helmet, Cloudflare, or Apache.

---

## 🛠️ DevTools Panel (Modular Architecture)

Open DevTools (<kbd>F12</kbd>) → **CSP Builder** tab:

1. **Requests & Violations (`violations-tab.js`)**
   - Real-time event log with parsed detail split-pane and raw JSON inspect
   - Statistics bar: Total count, Unique Origins, Top Directives
   - Filter by disposition (`All`, `Enforce`, `Report-Only`), search by directive or blocked URL
   - Export to formatted JSON

2. **Built Policy (`built-tab.js`)**
   - Live assembled policy from browser violations and discovered DOM/network resources
   - Interactive Security Score Gauge (`A+` to `F` rating)
   - **Lean Policy** toggle ("Política Enxuta"): Omit directives already covered by `default-src 'self'`
   - Per-source rejection chips (✕) to prune unwanted origins
   - **Google Evaluator ↗** button copies the policy and opens the [official Google CSP Evaluator](https://csp-evaluator.withgoogle.com/) for auditing
   - **Send to Editor** button for direct policy fine-tuning

3. **Policy Editor (`editor-tab.js`)**
   - Interactive directive builder with Category Selector dropdown (including CSP Level 3 `navigate-to`)
   - Autocomplete suggestions for CSP keywords, schemes, and detected origins
   - "Import Page CSP" button to pull existing policy directly from the inspected page
   - **Make Lean** button: Prune redundant directives covered by `default-src`
   - **Multi-Framework Exporters**:
     - HTTP Header (`Content-Security-Policy: ...`)
     - Nginx (`add_header ...`)
     - Apache (`Header always set ...`)
     - Caddyfile (`header ...`)
     - Cloudflare Pages / Workers (`_headers`)
     - Next.js (`next.config.js` headers function)
     - Express.js with Helmet (`helmet.contentSecurityPolicy(...)`)
     - HTML Meta Tag (`<meta http-equiv="Content-Security-Policy" ...>`)
     - JSON Object
   - **Google Evaluator ↗** button for one-click audit on the official tool
   - Apply candidate policy with one-click page reload

4. **Hash Tool (`hash-tab.js`)**
   - SHA-256, SHA-384, and SHA-512 cryptographic hash calculator for inline scripts/styles
   - SRI (Subresource Integrity) attribute generator
   - Quick clipboard copy buttons

---

## 📦 Installation & Quick Start

1. Clone or download this repository:
   ```bash
   git clone https://github.com/your-username/CSPBuilder.git
   cd CSPBuilder
   ```
2. Open Chrome → Navigate to `chrome://extensions/`
3. Enable **Developer mode** (toggle in top-right corner)
4. Click **Load unpacked** and select the `CSPBuilder` root directory
5. The CSP Builder shield icon appears in your extensions toolbar!

---

## 🧪 Testing Suite & Demo Playground

### 1. Automated Unit Tests (70 assertions)
```bash
npm test
```
Runs 70 comprehensive tests covering:
- CSP Parser, Serializer, Validator & Scorer
- Lean Policy Minimization Engine ("Política Enxuta")
- Directives Metadata Catalog (including `navigate-to`)
- Cryptographic SHA & SRI Hash Calculator
- Auto-Assembly Build Engine
- Google CSP Evaluator Analysis Rules

### 2. End-to-End Chrome Extension Integration Tests (Playwright)
```bash
npm run test:integration
```
Automated browser testing covering:
- Service Worker lifecycle & background messaging
- Toolbar Popup UI, enable toggle, and mode transitions
- DevTools Panel modular tabs, editor dropdowns, and hash generation
- Real-time DOM observation and traffic capture pipeline

### 3. Run All Tests
```bash
npm run test:all
```

### 4. Interactive Demo Playground
```bash
npm run demo
```
Spawns an interactive test playground at `http://localhost:8080` with buttons to simulate external scripts, reCAPTCHA, inline eval, font loading, workers, iframes, and CSP bypasses.

---

## 🔒 Privacy & Performance

- **100% Local-First** — Zero telemetry, no external server calls, no trackers
- **Bundled Fonts** — Inter and JetBrains Mono fonts are bundled locally as valid `.woff2` assets
- **MV3 State Persistence** — Resilient `chrome.storage.session` and `chrome.storage.local` caching to survive service worker idle termination
- **No Accounts** — Instant workbench access with zero configuration

---

## 📁 Repository Architecture

```
CSPBuilder/
├── manifest.json                        # Manifest V3 configuration & CSP
├── package.json                         # Scripts for tests, integration, and demo
├── tests/
│   ├── unit.test.js                     # 70-assertion Unit Test Suite
│   ├── integration/                     # Playwright End-to-End Extension Test Suite
│   │   └── extension.test.js
│   └── demo/                            # Local interactive test playground & server
│       ├── demo-site.html
│       └── server.js
├── src/
│   ├── background/
│   │   ├── service-worker.js            # Central orchestrator & message router
│   │   ├── state-manager.js             # Persistent session/local storage manager
│   │   ├── rules-manager.js             # declarativeNetRequest dynamic rules manager
│   │   └── build-engine.js              # Auto-assembly & violation processing engine
│   ├── content/
│   │   └── content.js                   # Multi-layer resource & violation observer
│   ├── popup/
│   │   ├── popup.html / css / js        # Toolbar popup UI & Google Evaluator redirect
│   ├── devtools/
│   │   ├── devtools.html / js           # DevTools page registrar
│   │   ├── panel.html / css             # DevTools UI markup & styling
│   │   ├── panel.js                     # Main DevTools Orchestrator
│   │   └── tabs/                        # Modular DevTools Tab Controllers
│   │       ├── shared.js                # State, DOM helpers, messaging & scanning
│   │       ├── violations-tab.js        # Requests & Violations view
│   │       ├── built-tab.js             # Auto-assembled Lean Policy view
│   │       ├── editor-tab.js            # Policy Editor & Exporters
│   │       └── hash-tab.js              # Hash Calculator & SRI generator
│   ├── lib/
│   │   ├── csp-parser.js                # Parser, serializer, validator, scorer & lean optimizer
│   │   ├── csp-directives-meta.js       # Full metadata catalog (W3C CSP Level 3)
│   │   ├── hash-calculator.js           # SHA-256/384/512 & SRI hash generator
│   │   └── google-csp-evaluator.js      # Google CSP Evaluator rule engine & bypass catalog
│   └── assets/
│       ├── fonts/                       # Bundled Inter & JetBrains Mono woff2 fonts
│       ├── icons/                       # Resized icons (16, 32, 48, 128px)
│       └── styles/variables.css         # CSS design tokens & typography
└── README.md
```

---

## 📄 License

MIT
