/**
 * Content Script — Multi-Layer Resource & Violation Observer
 * Injected into every page at document_start.
 *
 * Captures:
 * 1. SecurityPolicyViolationEvent (CSP violations)
 * 2. Performance Resource Timing (all loaded network requests & assets)
 * 3. DOM Elements (inline scripts, inline styles, embeds, iframes, forms)
 * 4. Dynamic DOM mutations
 */

(function () {
  'use strict';

  const seenUrls = new Set();
  const seenInline = new Set();

  function safeSend(msg) {
    try {
      chrome.runtime.sendMessage(msg).catch(() => {});
    } catch {
      // Extension context might be unloaded
    }
  }

  // ── 1. CSP Violation Listener ──
  document.addEventListener('securitypolicyviolation', (e) => {
    const violation = {
      type: 'csp-violation',
      ts: Date.now(),
      documentURL: e.documentURI || document.location.href,
      blockedURL: e.blockedURI || '',
      effectiveDirective: e.effectiveDirective || '',
      originalPolicy: e.originalPolicy || '',
      violatedDirective: e.violatedDirective || '',
      disposition: e.disposition || 'enforce',
      statusCode: e.statusCode || 0,
      sample: e.sample || '',
      sourceFile: e.sourceFile || '',
      lineNumber: e.lineNumber || 0,
      columnNumber: e.columnNumber || 0,
    };

    safeSend(violation);
  });

  // ── 2. Helper: Map initiator / element to CSP directive ──
  function mapInitiatorToDirective(initiatorType, url) {
    switch (initiatorType) {
      case 'script':
        return 'script-src-elem';
      case 'link':
      case 'css':
        if (url && (url.includes('.css') || url.includes('fonts.googleapis.com/css'))) return 'style-src-elem';
        if (url && (url.includes('.woff') || url.includes('.ttf') || url.includes('.otf'))) return 'font-src';
        return 'style-src-elem';
      case 'img':
      case 'image':
        return 'img-src';
      case 'fetch':
      case 'xmlhttprequest':
      case 'beacon':
        return 'connect-src';
      case 'iframe':
      case 'frame':
      case 'subdocument':
        return 'frame-src';
      case 'audio':
      case 'video':
        return 'media-src';
      default: {
        if (!url) return 'connect-src';
        if (url.match(/\.(js|mjs)($|\?)/i)) return 'script-src-elem';
        if (url.match(/\.css($|\?)/i)) return 'style-src-elem';
        if (url.match(/\.(woff2?|ttf|otf|eot)($|\?)/i)) return 'font-src';
        if (url.match(/\.(png|jpe?g|gif|svg|webp|ico|avif)($|\?)/i)) return 'img-src';
        if (url.match(/\.(mp4|webm|ogg|mp3|wav)($|\?)/i)) return 'media-src';
        return 'connect-src';
      }
    }
  }

  // ── 3. Performance Resource Timing Observer ──
  function handleResourceEntry(entry) {
    if (!entry.name || seenUrls.has(entry.name)) return;
    if (entry.name.startsWith('blob:') || entry.name.startsWith('data:') || entry.name.startsWith('chrome-extension:')) return;

    seenUrls.add(entry.name);
    const directive = mapInitiatorToDirective(entry.initiatorType, entry.name);

    safeSend({
      type: 'page-resource',
      ts: Date.now(),
      documentURL: document.location.href,
      resourceURL: entry.name,
      initiatorType: entry.initiatorType || 'other',
      effectiveDirective: directive,
      duration: entry.duration || 0,
      transferSize: entry.transferSize || 0,
    });
  }

  try {
    if (window.PerformanceObserver) {
      const observer = new PerformanceObserver((list) => {
        list.getEntries().forEach(handleResourceEntry);
      });
      observer.observe({ entryTypes: ['resource'] });
    }
  } catch (err) {
    console.debug('CSP Builder: PerformanceObserver error', err);
  }

  // Harvest any existing entries
  function harvestPerformanceEntries() {
    try {
      const entries = performance.getEntriesByType('resource');
      entries.forEach(handleResourceEntry);
    } catch {}
  }

  // ── 4. DOM Element & Inline Code Scanner ──
  function scanDOM() {
    harvestPerformanceEntries();

    // Scripts
    document.querySelectorAll('script').forEach((script) => {
      if (script.src) {
        if (!seenUrls.has(script.src)) {
          seenUrls.add(script.src);
          safeSend({
            type: 'page-resource',
            ts: Date.now(),
            documentURL: document.location.href,
            resourceURL: script.src,
            initiatorType: 'script',
            effectiveDirective: 'script-src-elem',
          });
        }
      } else if (script.textContent && script.textContent.trim()) {
        const hashKey = 'script:' + script.textContent.trim().substring(0, 40);
        if (!seenInline.has(hashKey)) {
          seenInline.add(hashKey);
          safeSend({
            type: 'page-resource',
            ts: Date.now(),
            documentURL: document.location.href,
            resourceURL: 'inline',
            initiatorType: 'inline-script',
            effectiveDirective: 'script-src-elem',
            sample: script.textContent.trim().substring(0, 100),
          });
        }
      }
    });

    // Stylesheets & Inline Styles
    document.querySelectorAll('link[rel*="stylesheet"], link[rel="preload"][as="style"]').forEach((link) => {
      if (link.href && !seenUrls.has(link.href)) {
        seenUrls.add(link.href);
        safeSend({
          type: 'page-resource',
          ts: Date.now(),
          documentURL: document.location.href,
          resourceURL: link.href,
          initiatorType: 'link',
          effectiveDirective: 'style-src-elem',
        });
      }
    });

    document.querySelectorAll('style').forEach((style) => {
      if (style.textContent && style.textContent.trim()) {
        const hashKey = 'style:' + style.textContent.trim().substring(0, 40);
        if (!seenInline.has(hashKey)) {
          seenInline.add(hashKey);
          safeSend({
            type: 'page-resource',
            ts: Date.now(),
            documentURL: document.location.href,
            resourceURL: 'inline',
            initiatorType: 'inline-style',
            effectiveDirective: 'style-src-elem',
            sample: style.textContent.trim().substring(0, 100),
          });
        }
      }
    });

    // Images
    document.querySelectorAll('img[src], source[srcset]').forEach((el) => {
      const src = el.src || el.srcset;
      if (src && !src.startsWith('data:') && !seenUrls.has(src)) {
        seenUrls.add(src);
        safeSend({
          type: 'page-resource',
          ts: Date.now(),
          documentURL: document.location.href,
          resourceURL: src,
          initiatorType: 'img',
          effectiveDirective: 'img-src',
        });
      }
    });

    // iframes
    document.querySelectorAll('iframe[src]').forEach((iframe) => {
      if (iframe.src && !seenUrls.has(iframe.src)) {
        seenUrls.add(iframe.src);
        safeSend({
          type: 'page-resource',
          ts: Date.now(),
          documentURL: document.location.href,
          resourceURL: iframe.src,
          initiatorType: 'iframe',
          effectiveDirective: 'frame-src',
        });
      }
    });

    // Forms
    document.querySelectorAll('form[action]').forEach((form) => {
      if (form.action && !seenUrls.has(form.action)) {
        seenUrls.add(form.action);
        safeSend({
          type: 'page-resource',
          ts: Date.now(),
          documentURL: document.location.href,
          resourceURL: form.action,
          initiatorType: 'form',
          effectiveDirective: 'form-action',
        });
      }
    });
  }

  // ── 5. MutationObserver for dynamic DOM injections ──
  const mutationObserver = new MutationObserver(() => {
    scanDOM();
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      scanDOM();
      if (document.body) {
        mutationObserver.observe(document.body, { childList: true, subtree: true });
      }
    });
  } else {
    scanDOM();
    if (document.body) {
      mutationObserver.observe(document.body, { childList: true, subtree: true });
    }
  }

  // Periodic harvest in the first few seconds of page lifecycle
  setTimeout(scanDOM, 500);
  setTimeout(scanDOM, 1500);
  setTimeout(scanDOM, 3000);

  // ── 6. Listen for manual scan requests from Extension ──
  chrome.runtime.onMessage.addListener((req, _sender, sendResponse) => {
    if (req.action === 'scanDOM') {
      scanDOM();
      sendResponse({ status: 'scanned', count: seenUrls.size });
    }
    return true;
  });
})();
