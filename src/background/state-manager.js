/**
 * State Manager — Persistent state for MV3 service worker.
 * 
 * MV3 service workers are ephemeral — Chrome kills them after ~30s of inactivity.
 * This manager uses chrome.storage.session (fast, per-session) as the source of truth,
 * with an in-memory cache for hot-path reads and write-through on mutations.
 */

const STORAGE_KEYS = {
  TAB_STATE: '_tabState',
  VIOLATIONS: '_violations',
  BUILD_POLICIES: '_buildPolicies',
};

const MAX_VIOLATIONS_PER_DOMAIN = 500;

// ── In-memory cache ──
let _tabStateCache = null;    // { [tabId]: { domain, mode, enabled } }
let _violationsCache = null;  // { [domain]: violation[] }
let _buildPoliciesCache = null; // { [domain]: { [directive]: string[] } }
let _initialized = false;

/**
 * Initialize the state manager. Must be called on service worker start.
 */
export async function initialize() {
  if (_initialized) return;

  // Allow DevTools and content scripts to access session storage
  try {
    await chrome.storage.session.setAccessLevel({
      accessLevel: 'TRUSTED_AND_UNTRUSTED_CONTEXTS'
    });
  } catch {
    // Already set or not supported
  }

  const data = await chrome.storage.session.get([
    STORAGE_KEYS.TAB_STATE,
    STORAGE_KEYS.VIOLATIONS,
    STORAGE_KEYS.BUILD_POLICIES,
  ]);

  _tabStateCache = data[STORAGE_KEYS.TAB_STATE] || {};
  _violationsCache = data[STORAGE_KEYS.VIOLATIONS] || {};
  _buildPoliciesCache = data[STORAGE_KEYS.BUILD_POLICIES] || {};
  _initialized = true;
}

async function ensureInitialized() {
  if (!_initialized) await initialize();
}

// ══════════════════════════════════════
// TAB STATE
// ══════════════════════════════════════

export async function getTabState(tabId) {
  await ensureInitialized();
  return _tabStateCache[tabId] || null;
}

export async function setTabState(tabId, state) {
  await ensureInitialized();
  _tabStateCache[tabId] = state;
  await _persistTabState();
}

export async function deleteTabState(tabId) {
  await ensureInitialized();
  delete _tabStateCache[tabId];
  await _persistTabState();
}

export async function getAllTabStates() {
  await ensureInitialized();
  return { ..._tabStateCache };
}

async function _persistTabState() {
  await chrome.storage.session.set({
    [STORAGE_KEYS.TAB_STATE]: { ..._tabStateCache }
  });
}

// ══════════════════════════════════════
// VIOLATIONS
// ══════════════════════════════════════

export async function getViolations(domain) {
  await ensureInitialized();
  return _violationsCache[domain] || [];
}

export async function addViolation(domain, violation) {
  await ensureInitialized();
  if (!_violationsCache[domain]) {
    _violationsCache[domain] = [];
  }
  violation.id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  _violationsCache[domain].unshift(violation);
  if (_violationsCache[domain].length > MAX_VIOLATIONS_PER_DOMAIN) {
    _violationsCache[domain].length = MAX_VIOLATIONS_PER_DOMAIN;
  }
  await _persistViolations();
  return violation;
}

export async function clearViolations(domain) {
  await ensureInitialized();
  _violationsCache[domain] = [];
  await _persistViolations();
}

export async function getViolationCount(domain) {
  await ensureInitialized();
  return (_violationsCache[domain] || []).length;
}

async function _persistViolations() {
  // Debounced write — violations can be high-frequency
  if (_persistViolations._timer) clearTimeout(_persistViolations._timer);
  _persistViolations._timer = setTimeout(async () => {
    await chrome.storage.session.set({
      [STORAGE_KEYS.VIOLATIONS]: { ..._violationsCache }
    });
  }, 250);
}

// ══════════════════════════════════════
// BUILD POLICIES
// ══════════════════════════════════════

export async function getBuildPolicy(domain) {
  await ensureInitialized();
  return _buildPoliciesCache[domain] || null;
}

export async function setBuildPolicy(domain, policyObj) {
  await ensureInitialized();
  _buildPoliciesCache[domain] = policyObj;
  await _persistBuildPolicies();
}

export async function deleteBuildPolicy(domain) {
  await ensureInitialized();
  delete _buildPoliciesCache[domain];
  await _persistBuildPolicies();
}

async function _persistBuildPolicies() {
  await chrome.storage.session.set({
    [STORAGE_KEYS.BUILD_POLICIES]: { ..._buildPoliciesCache }
  });
  // Also persist to chrome.storage.local for cross-session survival
  await chrome.storage.local.set({
    domains_buildPolicies: { ..._buildPoliciesCache }
  });
}

/**
 * Restore build policies from local storage (cross-session).
 * Called once on first install or after browser restart.
 */
export async function restoreBuildPoliciesFromLocal() {
  const data = await chrome.storage.local.get('domains_buildPolicies');
  if (data.domains_buildPolicies) {
    _buildPoliciesCache = { ..._buildPoliciesCache, ...data.domains_buildPolicies };
    await chrome.storage.session.set({
      [STORAGE_KEYS.BUILD_POLICIES]: _buildPoliciesCache
    });
  }
}

// ══════════════════════════════════════
// HELPERS
// ══════════════════════════════════════

/**
 * Find all tab IDs that have a specific domain enabled.
 */
export async function getTabsForDomain(domain) {
  await ensureInitialized();
  return Object.entries(_tabStateCache)
    .filter(([, state]) => state.domain === domain)
    .map(([tabId]) => parseInt(tabId));
}
