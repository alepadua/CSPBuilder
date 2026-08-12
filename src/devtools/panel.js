/**
 * DevTools Panel Controller (Orchestrator)
 * Manages lifecycle, toolbar, network inspection listeners, and tab components.
 */

import {
  state,
  $,
  sendMessage,
  setMode,
  updateModeButtons,
  switchTab,
  triggerPageScan,
  inferDirectiveFromNetworkRequest,
  tabCallbacks,
} from './tabs/shared.js';

import { setupViolationsTab, refreshViolations, renderViolations } from './tabs/violations-tab.js';
import { setupBuiltTab, refreshBuiltPolicy } from './tabs/built-tab.js';
import { setupEditorTab } from './tabs/editor-tab.js';
import { setupHashToolTab } from './tabs/hash-tab.js';

// ── Initialization ──
async function init() {
  if (chrome.devtools && chrome.devtools.inspectedWindow) {
    state.currentTabId = chrome.devtools.inspectedWindow.tabId;

    // Query inspected page hostname
    chrome.devtools.inspectedWindow.eval('window.location.hostname', async (result) => {
      state.currentDomain = result || 'unknown';
      const domainEl = $('panelDomain');
      if (domainEl) domainEl.textContent = state.currentDomain;

      // Auto-activate tab in background so requests are never ignored
      await sendMessage({ action: 'ensureActive', tabId: state.currentTabId, domain: state.currentDomain });
      await loadState();

      // Trigger initial deep scan of DOM and Performance resources
      triggerPageScan(false);
    });
  }

  setupToolbar();
  setupTabs();
  setupViolationsTab();
  setupEditorTab();
  setupBuiltTab();
  setupHashToolTab();
  setupDevToolsNetworkListener();
  listenForUpdates();
}

// ── Toolbar & Mode Switching ──
function setupToolbar() {
  const modeBtns = document.querySelectorAll('.toolbar-mode-btn');
  modeBtns.forEach(btn => {
    btn.addEventListener('click', async () => {
      const mode = btn.dataset.mode;
      await setMode(mode);
    });
  });

  const scanBtn = $('btnScanPage');
  if (scanBtn) {
    scanBtn.addEventListener('click', () => {
      triggerPageScan(true);
    });
  }
}

// ── Tab Switching ──
function setupTabs() {
  document.querySelectorAll('.panel__tab').forEach(tab => {
    tab.addEventListener('click', () => {
      switchTab(tab.dataset.tab);
    });
  });
}

// ── Load Initial State ──
async function loadState() {
  const serverState = await sendMessage({ action: 'getState', tabId: state.currentTabId });
  state.currentMode = serverState.mode || 'observe';
  updateModeButtons(state.currentMode);
  await refreshViolations();
  await refreshBuiltPolicy();
}

// ── DevTools Native Network Inspection ──
function setupDevToolsNetworkListener() {
  if (!chrome.devtools || !chrome.devtools.network) return;

  chrome.devtools.network.onRequestFinished.addListener((request) => {
    if (!request || !request.request || !request.request.url) return;
    const url = request.request.url;

    if (url.startsWith('data:') || url.startsWith('blob:') || url.startsWith('chrome-extension:')) return;

    const mimeType = (request.response && request.response.content && request.response.content.mimeType) || '';
    const directive = inferDirectiveFromNetworkRequest(request.request, mimeType);

    sendMessage({
      action: 'recordNetworkRequest',
      tabId: state.currentTabId,
      domain: state.currentDomain,
      request: {
        url,
        method: request.request.method,
        mimeType,
        effectiveDirective: directive,
        initiatorType: request._resourceType || 'network',
      },
    });
  });
}

// ── Real-time Updates Listener ──
function listenForUpdates() {
  if (!chrome.runtime || !chrome.runtime.onMessage) return;

  chrome.runtime.onMessage.addListener((message) => {
    if (message.domain !== state.currentDomain) return;

    if (message.type === 'new-violation' || message.type === 'new-resource' || message.type === 'violation-processed') {
      const record = message.resource || message.violation;
      if (record) {
        if (!state.violations.some(v => v.id === record.id || (v.blockedURL === record.blockedURL && v.effectiveDirective === record.effectiveDirective))) {
          state.violations.unshift(record);
          renderViolations();
        }
      }
      refreshBuiltPolicy();
    }
  });
}

// ── Boot ──
init();
