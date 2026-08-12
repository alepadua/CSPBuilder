/**
 * Service Worker — Central orchestrator for CSP Builder.
 * Manages state, message passing, resource discovery, and CSP coordination.
 * 
 * All state is persisted via StateManager to survive MV3 service worker termination.
 */

import { applyCSP, removeDomainRules, removeAllRules, initRuleIds } from './rules-manager.js';
import {
  processViolation, processResource, createFreshBuildPolicy, getBuiltPolicyString,
  policyMapToObject, objectToPolicyMap, STRICT_BASE_POLICY,
} from './build-engine.js';
import * as State from './state-manager.js';

// ── Constants ──
const MODES = { OBSERVE: 'observe', REWRITE: 'rewrite', BUILD: 'build' };

// ── Badge colors ──
const BADGE_COLORS = {
  disabled: '#6e7681',
  observe: '#58a6ff',
  rewrite: '#d29922',
  build: '#3fb950',
};

// ── Initialization ──
State.initialize();

chrome.runtime.onInstalled.addListener(async () => {
  await chrome.storage.local.set({
    settings: { defaultMode: MODES.OBSERVE },
  });
  await removeAllRules();
  await State.restoreBuildPoliciesFromLocal();
});

chrome.runtime.onStartup.addListener(async () => {
  await State.initialize();
  await initRuleIds();
  await State.restoreBuildPoliciesFromLocal();
});

// ── Message handling ──
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'csp-violation') {
    handleViolation(message, sender);
    return false;
  }

  if (message.type === 'page-resource') {
    handlePageResource(message, sender);
    return false;
  }

  // Async message handling
  handleMessage(message, sender).then(sendResponse).catch(err => {
    console.error('Message handler error:', err);
    sendResponse({ error: err.message });
  });
  return true;
});

async function handleMessage(message, _sender) {
  await State.initialize();

  switch (message.action) {
    case 'getState':
      return getTabState(message.tabId);

    case 'setMode':
      return setMode(message.tabId, message.domain, message.mode);

    case 'enable':
      return enableForDomain(message.tabId, message.domain);

    case 'disable':
      return disableForDomain(message.tabId, message.domain);

    case 'ensureActive':
      return ensureTabActive(message.tabId, message.domain);

    case 'getViolations':
      return { violations: await State.getViolations(message.domain) };

    case 'clearViolations':
      return clearViolations(message.domain);

    case 'setRewritePolicy':
      return setRewritePolicy(message.tabId, message.domain, message.policy, message.disposition);

    case 'getBuildPolicy':
      return getBuildPolicy(message.domain);

    case 'setBuildPolicyDirect':
      await State.setBuildPolicy(message.domain, message.policy);
      const policyMap = objectToPolicyMap(message.policy);
      const policyStr = getBuiltPolicyString(policyMap);
      await applyCSP(message.domain, policyStr, 'enforce');
      return { success: true };

    case 'resetBuildPolicy':
      return resetBuildPolicy(message.domain);

    case 'getStoredDomains':
      return getStoredDomains();

    case 'getCurrentCSP':
      return getCurrentCSP(message.tabId);

    case 'recordNetworkRequest':
      return recordNetworkRequest(message.tabId, message.domain, message.request);

    default:
      return { error: `Unknown action: ${message.action}` };
  }
}

// ── Auto-activate tab for DevTools ──
async function ensureTabActive(tabId, domain) {
  if (!domain || domain === 'unknown') return { enabled: false };
  let state = await State.getTabState(tabId);
  if (!state || !state.enabled) {
    state = { enabled: true, domain, mode: MODES.OBSERVE };
    await State.setTabState(tabId, state);
    updateBadgeMode(tabId, state.mode);
  }
  const count = await State.getViolationCount(domain);
  return { enabled: true, mode: state.mode, violationCount: count };
}

// ── Violation handling ──
async function handleViolation(violation, sender) {
  const tabId = sender.tab?.id;
  if (!tabId) return;

  await State.initialize();
  let state = await State.getTabState(tabId);
  
  // Auto-register domain if tab has a domain
  const domain = state?.domain || extractHostname(sender.tab?.url);
  if (!domain) return;

  if (!state) {
    state = { enabled: true, domain, mode: MODES.OBSERVE };
    await State.setTabState(tabId, state);
  }

  // Store violation
  await State.addViolation(domain, violation);
  const count = await State.getViolationCount(domain);
  updateBadge(tabId, count);

  // Auto-assemble in Build mode or background
  let policyObj = await State.getBuildPolicy(domain);
  let policyMap = policyObj ? objectToPolicyMap(policyObj) : createFreshBuildPolicy();
  const result = processViolation(policyMap, violation, domain);

  if (result.added) {
    await State.setBuildPolicy(domain, policyMapToObject(policyMap));
    if (state.mode === MODES.BUILD) {
      const policyStr = getBuiltPolicyString(policyMap);
      applyCSP(domain, policyStr, 'enforce').catch(() => {});
    }
  }

  broadcastToExtension({
    type: 'violation-processed',
    domain,
    violation,
    added: result.added,
    warning: result.warning,
    builtPolicy: getBuiltPolicyString(policyMap),
  });
}

// ── Observed Page Resource Handling ──
async function handlePageResource(resource, sender) {
  const tabId = sender.tab?.id;
  if (!tabId) return;

  await State.initialize();
  let state = await State.getTabState(tabId);
  const domain = state?.domain || extractHostname(sender.tab?.url);
  if (!domain) return;

  if (!state) {
    state = { enabled: true, domain, mode: MODES.OBSERVE };
    await State.setTabState(tabId, state);
  }

  // Convert resource to structured record
  const record = {
    id: `res-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
    ts: resource.ts || Date.now(),
    effectiveDirective: resource.effectiveDirective || 'other',
    blockedURL: resource.resourceURL,
    documentURL: resource.documentURL || sender.tab?.url,
    disposition: 'observed',
    sample: resource.sample || resource.initiatorType || '',
    initiatorType: resource.initiatorType,
  };

  // Add to domain log
  await State.addViolation(domain, record);
  const count = await State.getViolationCount(domain);
  updateBadge(tabId, count);

  // Auto-assemble into Policy
  let policyObj = await State.getBuildPolicy(domain);
  let policyMap = policyObj ? objectToPolicyMap(policyObj) : createFreshBuildPolicy();
  const result = processResource(policyMap, resource, domain);

  if (result.added) {
    await State.setBuildPolicy(domain, policyMapToObject(policyMap));
    if (state.mode === MODES.BUILD) {
      const policyStr = getBuiltPolicyString(policyMap);
      applyCSP(domain, policyStr, 'enforce').catch(() => {});
    }
  }

  broadcastToExtension({
    type: 'new-resource',
    domain,
    resource: record,
    added: result.added,
    builtPolicy: getBuiltPolicyString(policyMap),
  });
}

// ── Direct DevTools Network Request Injection ──
async function recordNetworkRequest(tabId, domain, req) {
  if (!domain) return { success: false };
  await State.initialize();

  let state = await State.getTabState(tabId);
  if (!state) {
    state = { enabled: true, domain, mode: MODES.OBSERVE };
    await State.setTabState(tabId, state);
  }

  const record = {
    id: `net-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
    ts: Date.now(),
    effectiveDirective: req.effectiveDirective || 'connect-src',
    blockedURL: req.url,
    documentURL: req.documentURL || '',
    disposition: 'network',
    sample: `${req.method || 'GET'} ${req.mimeType || ''}`,
  };

  await State.addViolation(domain, record);
  const count = await State.getViolationCount(domain);
  updateBadge(tabId, count);

  let policyObj = await State.getBuildPolicy(domain);
  let policyMap = policyObj ? objectToPolicyMap(policyObj) : createFreshBuildPolicy();
  const result = processResource(policyMap, {
    effectiveDirective: req.effectiveDirective,
    resourceURL: req.url,
    initiatorType: req.initiatorType || 'network',
  }, domain);

  if (result.added) {
    await State.setBuildPolicy(domain, policyMapToObject(policyMap));
  }

  broadcastToExtension({
    type: 'new-resource',
    domain,
    resource: record,
    added: result.added,
    builtPolicy: getBuiltPolicyString(policyMap),
  });

  return { success: true };
}

// ── State management ──
async function getTabState(tabId) {
  const state = await State.getTabState(tabId);
  if (!state) return { enabled: false, mode: MODES.OBSERVE, domain: null, violationCount: 0 };
  const count = await State.getViolationCount(state.domain);
  return {
    enabled: state.enabled,
    mode: state.mode,
    domain: state.domain,
    violationCount: count,
  };
}

async function enableForDomain(tabId, domain) {
  const existing = await State.getTabState(tabId);
  const state = existing || { mode: MODES.OBSERVE };
  state.enabled = true;
  state.domain = domain;
  await State.setTabState(tabId, state);

  updateBadgeMode(tabId, state.mode);
  const count = await State.getViolationCount(domain);
  updateBadge(tabId, count);

  return { success: true, state };
}

async function disableForDomain(tabId, domain) {
  const state = await State.getTabState(tabId);
  if (state) {
    state.enabled = false;
    await State.setTabState(tabId, state);
  }

  await removeDomainRules(domain);
  updateBadgeMode(tabId, 'disabled');
  chrome.action.setBadgeText({ text: '', tabId });

  return { success: true };
}

async function setMode(tabId, domain, mode) {
  const existing = await State.getTabState(tabId);
  const state = existing || { enabled: true, domain };
  state.mode = mode;
  state.domain = domain;
  state.enabled = true;
  await State.setTabState(tabId, state);

  await removeDomainRules(domain);

  if (mode === MODES.BUILD) {
    let policyObj = await State.getBuildPolicy(domain);
    let policyMap;

    if (!policyObj) {
      policyMap = createFreshBuildPolicy();
      await State.setBuildPolicy(domain, policyMapToObject(policyMap));
    } else {
      policyMap = objectToPolicyMap(policyObj);
    }

    const policyStr = getBuiltPolicyString(policyMap);
    await applyCSP(domain, policyStr, 'enforce');
  }

  updateBadgeMode(tabId, mode);
  return { success: true, mode };
}

async function setRewritePolicy(tabId, domain, policy, disposition = 'enforce') {
  await applyCSP(domain, policy, disposition);
  return { success: true };
}

async function clearViolations(domain) {
  await State.clearViolations(domain);
  const tabs = await State.getTabsForDomain(domain);
  for (const tabId of tabs) {
    updateBadge(tabId, 0);
  }
  return { success: true };
}

async function getBuildPolicy(domain) {
  let policyObj = await State.getBuildPolicy(domain);
  if (!policyObj) {
    const freshMap = createFreshBuildPolicy();
    policyObj = policyMapToObject(freshMap);
    await State.setBuildPolicy(domain, policyObj);
  }
  const policyMap = objectToPolicyMap(policyObj);
  return {
    policy: policyObj,
    policyString: getBuiltPolicyString(policyMap),
  };
}

async function resetBuildPolicy(domain) {
  const freshMap = createFreshBuildPolicy();
  await State.setBuildPolicy(domain, policyMapToObject(freshMap));
  await removeDomainRules(domain);
  const policyStr = getBuiltPolicyString(freshMap);
  return { success: true, policyString: policyStr };
}

async function getStoredDomains() {
  const data = await chrome.storage.local.get('domains_buildPolicies');
  return { domains: data.domains_buildPolicies || {} };
}

async function getCurrentCSP(tabId) {
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
        return meta ? meta.getAttribute('content') : null;
      },
    });
    return { csp: results?.[0]?.result || null, source: 'meta' };
  } catch {
    return { csp: null, source: null };
  }
}

function extractHostname(urlStr) {
  try {
    return new URL(urlStr).hostname;
  } catch {
    return null;
  }
}

function updateBadge(tabId, count) {
  const text = count > 0 ? (count > 999 ? '999+' : String(count)) : '';
  chrome.action.setBadgeText({ text, tabId }).catch(() => {});
}

function updateBadgeMode(tabId, mode) {
  const color = BADGE_COLORS[mode] || BADGE_COLORS.disabled;
  chrome.action.setBadgeBackgroundColor({ color, tabId }).catch(() => {});
}

function broadcastToExtension(message) {
  chrome.runtime.sendMessage(message).catch(() => {});
}

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const state = await State.getTabState(tabId);
  if (state) {
    removeDomainRules(state.domain).catch(() => {});
    await State.deleteTabState(tabId);
  }
});

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const tabId = details.tabId;
  const state = await State.getTabState(tabId);
  if (!state || !state.enabled) return;

  try {
    const url = new URL(details.url);
    if (url.hostname !== state.domain) {
      removeDomainRules(state.domain).catch(() => {});
      state.enabled = false;
      await State.setTabState(tabId, state);
      chrome.action.setBadgeText({ text: '', tabId }).catch(() => {});
      updateBadgeMode(tabId, 'disabled');
    }
  } catch {}
});
