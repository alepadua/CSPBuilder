/**
 * Rules Manager — Abstraction over chrome.declarativeNetRequest
 * Manages dynamic rules for CSP header modification.
 */

// Rule ID space: 1000-9999 for CSP rules
let nextRuleId = 1000;

/**
 * Initialize rule IDs by checking existing dynamic rules.
 * Prevents ID collisions after service worker restart.
 */
export async function initRuleIds() {
  try {
    const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
    if (existingRules.length > 0) {
      const maxId = Math.max(...existingRules.map(r => r.id));
      nextRuleId = maxId + 1;
    }
  } catch {
    nextRuleId = 1000;
  }
}

// Auto-init on module load
initRuleIds();

/**
 * Apply a CSP header to a specific domain.
 * Uses declarativeNetRequest to replace/set the CSP response header.
 *
 * @param {string} domain - The domain to apply the rule to (e.g., "example.com")
 * @param {string} policyString - The CSP policy string
 * @param {'enforce'|'report-only'} disposition - Which header to set
 * @returns {Promise<number>} The rule ID
 */
export async function applyCSP(domain, policyString, disposition = 'enforce') {
  const ruleId = nextRuleId++;
  const headerName = disposition === 'report-only'
    ? 'content-security-policy-report-only'
    : 'content-security-policy';

  // First remove any existing rules for this domain
  await removeDomainRules(domain);

  const rule = {
    id: ruleId,
    priority: 1,
    action: {
      type: 'modifyHeaders',
      responseHeaders: [
        // Remove the existing CSP headers
        { header: 'content-security-policy', operation: 'remove' },
        { header: 'content-security-policy-report-only', operation: 'remove' },
        // Set the new one
        { header: headerName, operation: 'set', value: policyString },
      ],
    },
    condition: {
      requestDomains: [domain],
      resourceTypes: ['main_frame', 'sub_frame'],
    },
  };

  await chrome.declarativeNetRequest.updateDynamicRules({
    addRules: [rule],
  });

  // Store mapping of domain -> ruleId
  await storeDomainRule(domain, ruleId);

  return ruleId;
}

/**
 * Remove CSP rules for a specific domain.
 */
export async function removeDomainRules(domain) {
  const stored = await getDomainRules();
  const ruleIds = stored[domain] || [];

  if (ruleIds.length > 0) {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: ruleIds,
    });
    delete stored[domain];
    await chrome.storage.local.set({ _cspRuleMap: stored });
  }
}

/**
 * Remove ALL dynamic CSP rules.
 */
export async function removeAllRules() {
  const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
  const ruleIds = existingRules.map(r => r.id);

  if (ruleIds.length > 0) {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: ruleIds,
    });
  }

  await chrome.storage.local.set({ _cspRuleMap: {} });
  nextRuleId = 1000;
}

/**
 * Get all currently active dynamic rules.
 */
export async function getActiveRules() {
  return chrome.declarativeNetRequest.getDynamicRules();
}

// ── Internal helpers ──

async function getDomainRules() {
  const result = await chrome.storage.local.get('_cspRuleMap');
  return result._cspRuleMap || {};
}

async function storeDomainRule(domain, ruleId) {
  const stored = await getDomainRules();
  if (!stored[domain]) stored[domain] = [];
  stored[domain].push(ruleId);
  await chrome.storage.local.set({ _cspRuleMap: stored });
}
