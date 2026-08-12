/**
 * Shared State and Utilities for DevTools Panel Tabs
 */

import { DIRECTIVES } from '../../lib/csp-directives-meta.js';

// ── Central Shared State ──
export const state = {
  currentDomain: null,
  currentTabId: null,
  currentMode: 'observe',
  violations: [],
  editorMap: new Map(),
  filterText: '',
  activeFilterCategory: 'all',
  selectedViolationId: null,
  leanBuiltMode: true,
};

// ── Tab Refresh Callbacks Registry ──
export const tabCallbacks = {
  refreshBuiltPolicy: async () => {},
  renderEditor: () => {},
  refreshViolations: async () => {},
  renderViolations: () => {},
};

// ── DOM Helpers ──
export const $ = (id) => document.getElementById(id);
export const toastContainer = $('toastContainer');

export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

export function showToast(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  if (!container) return;
  const el = document.createElement('div');
  el.className = `toast toast--${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 200ms ease';
    setTimeout(() => el.remove(), 200);
  }, 2200);
}

export function sendMessage(msg, timeoutMs = 3000) {
  return new Promise((resolve) => {
    let responded = false;
    const timer = setTimeout(() => {
      if (!responded) {
        responded = true;
        resolve({});
      }
    }, timeoutMs);

    try {
      chrome.runtime.sendMessage(msg, (response) => {
        if (responded) return;
        responded = true;
        clearTimeout(timer);
        if (chrome.runtime.lastError) {
          resolve({});
        } else {
          resolve(response || {});
        }
      });
    } catch {
      if (!responded) {
        responded = true;
        clearTimeout(timer);
        resolve({});
      }
    }
  });
}

export function getCategoryForDirective(directive) {
  const meta = DIRECTIVES[directive];
  return meta ? meta.category : 'fetch';
}

export function getGradeColor(grade) {
  const colors = {
    'A+': '#238636', 'A': '#3fb950', 'B': '#56d364',
    'C': '#d29922', 'D': '#f0883e', 'F': '#da3633',
  };
  return colors[grade] || '#6e7681';
}

export function switchTab(target) {
  document.querySelectorAll('.panel__tab').forEach(t => t.classList.remove('panel__tab--active'));
  const activeTabBtn = document.querySelector(`.panel__tab[data-tab="${target}"]`);
  if (activeTabBtn) activeTabBtn.classList.add('panel__tab--active');

  document.querySelectorAll('.panel__content').forEach(c => c.style.display = 'none');
  const contentMap = {
    violations: 'contentViolations',
    editor: 'contentEditor',
    built: 'contentBuilt',
    hash: 'contentHash',
  };
  const el = $(contentMap[target]);
  if (el) {
    el.style.display = 'flex';
    el.style.flexDirection = 'column';
  }
}

export async function setMode(mode) {
  state.currentMode = mode;
  updateModeButtons(mode);
  await sendMessage({ action: 'setMode', tabId: state.currentTabId, domain: state.currentDomain, mode });
  showToast(`Switched to ${mode.toUpperCase()} mode`, 'info');
  await tabCallbacks.refreshBuiltPolicy();
}

export function updateModeButtons(mode) {
  document.querySelectorAll('.toolbar-mode-btn').forEach(btn => {
    btn.classList.toggle('toolbar-mode-btn--active', btn.dataset.mode === mode);
  });
  const builtBadge = $('builtStatusBadge');
  if (builtBadge) {
    builtBadge.textContent = mode === 'build' ? 'Traffic Auto-Assembly Active (Enforcing)' : 'Passive Resource Discovery Active';
  }
}

export function inferDirectiveFromNetworkRequest(req, mimeType = '') {
  const url = (req && req.url ? req.url : '').toLowerCase();
  const mime = (mimeType || '').toLowerCase();

  if (mime.includes('javascript') || url.match(/\.(js|mjs)($|\?)/i)) return 'script-src-elem';
  if (mime.includes('css') || url.match(/\.css($|\?)/i)) return 'style-src-elem';
  if (mime.includes('font') || url.match(/\.(woff2?|ttf|otf|eot)($|\?)/i)) return 'font-src';
  if (mime.includes('image') || url.match(/\.(png|jpe?g|gif|svg|webp|ico|avif)($|\?)/i)) return 'img-src';
  if (mime.includes('video') || mime.includes('audio') || url.match(/\.(mp4|webm|ogg|mp3)($|\?)/i)) return 'media-src';
  return 'connect-src';
}

export function triggerPageScan(showUserToast = false) {
  if (!chrome.devtools || !chrome.devtools.inspectedWindow) return;

  const scanCode = `
    (() => {
      const items = [];
      try {
        if (window.performance && performance.getEntriesByType) {
          performance.getEntriesByType('resource').forEach(r => {
            items.push({ url: r.name, initiator: r.initiatorType });
          });
        }
      } catch {}
      document.querySelectorAll('script[src]').forEach(s => items.push({ url: s.src, initiator: 'script' }));
      document.querySelectorAll('link[rel*="stylesheet"]').forEach(l => items.push({ url: l.href, initiator: 'link' }));
      document.querySelectorAll('img[src]').forEach(i => items.push({ url: i.src, initiator: 'img' }));
      document.querySelectorAll('iframe[src]').forEach(f => items.push({ url: f.src, initiator: 'iframe' }));
      document.querySelectorAll('form[action]').forEach(f => items.push({ url: f.action, initiator: 'form' }));
      return items;
    })()
  `;

  chrome.devtools.inspectedWindow.eval(scanCode, (results, isException) => {
    if (isException || !results || !Array.isArray(results)) {
      if (showUserToast) showToast('Page scan complete', 'info');
      return;
    }

    let count = 0;
    for (const item of results) {
      if (item && item.url && !item.url.startsWith('chrome-extension:')) {
        count++;
        const directive = inferDirectiveFromNetworkRequest({ url: item.url }, item.initiator);
        sendMessage({
          action: 'recordNetworkRequest',
          tabId: state.currentTabId,
          domain: state.currentDomain,
          request: {
            url: item.url,
            method: 'GET',
            mimeType: item.initiator,
            effectiveDirective: directive,
            initiatorType: item.initiator || 'dom-scan',
          },
        });
      }
    }

    if (showUserToast) {
      showToast(`Scanned and harvested ${count} resources!`, 'success');
    }
  });
}
