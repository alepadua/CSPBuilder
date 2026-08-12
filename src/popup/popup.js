/**
 * Popup Controller — Manages the popup UI interactions and Google Evaluator mini card.
 */

const MODES = { OBSERVE: 'observe', REWRITE: 'rewrite', BUILD: 'build' };
const MODE_DESCRIPTIONS = {
  observe: "Site's own CSP is untouched. Violations stream in real-time.",
  rewrite: "Replace the site's CSP with your candidate policy. Reloads to enforce.",
  build: "Strict base policy active. Navigate the site — a working policy auto-assembles.",
};

let currentTabId = null;
let currentDomain = null;
let currentMode = MODES.OBSERVE;
let isRestrictedPage = false;

// ── DOM refs ──
const $ = (id) => document.getElementById(id);
const enableToggle = $('enableToggle');
const disabledState = $('disabledState');
const restrictedState = $('restrictedState');
const activeState = $('activeState');
const domainEl = $('currentDomain');
const modeDescText = $('modeDescText');
const violationCount = $('violationCount');
const violationsList = $('violationsListUl');
const violationsEmpty = $('violationsEmpty');
const rewriteEditor = $('rewriteEditor');
const rewritePolicyInput = $('rewritePolicy');
const rewriteDispositionSelect = $('rewriteDisposition');
const policyPreview = $('policyPreview');
const policyCode = $('policyCode');
const toastContainer = $('toastContainer');

// ── Initialize ──
async function init() {
  let tab;
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    tab = tabs[0];
    if (tab && tab.url && tab.url.startsWith('chrome-extension://')) {
      const allTabs = await chrome.tabs.query({});
      const webTab = allTabs.find(t => t.url && (t.url.startsWith('http://') || t.url.startsWith('https://')));
      if (webTab) tab = webTab;
    }
  } catch (err) {
    showToast('Failed to query current tab', 'error');
    return;
  }

  if (!tab || !tab.url) {
    showRestrictedState('No active tab');
    return;
  }

  currentTabId = tab.id;

  // Check for restricted URLs
  if (
    tab.url.startsWith('chrome://') ||
    tab.url.startsWith('chrome-extension://') ||
    tab.url.startsWith('edge://') ||
    tab.url.startsWith('brave://') ||
    tab.url.startsWith('about:') ||
    tab.url.startsWith('view-source:') ||
    tab.url.startsWith('devtools://')
  ) {
    isRestrictedPage = true;
    showRestrictedState('Browser Internal Page');
    return;
  }

  try {
    const url = new URL(tab.url);
    if (!['http:', 'https:'].includes(url.protocol)) {
      isRestrictedPage = true;
      showRestrictedState(url.protocol);
      return;
    }
    currentDomain = url.hostname;
    domainEl.textContent = currentDomain;
  } catch {
    showRestrictedState('Invalid URL');
    return;
  }

  // Get current state from service worker with timeout
  const state = await sendMessage({ action: 'getState', tabId: currentTabId });
  enableToggle.checked = Boolean(state.enabled);
  currentMode = state.mode || MODES.OBSERVE;

  if (state.enabled) {
    showActiveState();
    setActiveMode(currentMode);
    await refreshViolations();
    if (currentMode === MODES.BUILD) await refreshBuildPolicy();
    await refreshPopupEvaluator();
  } else {
    showDisabledState();
  }
}

// ── State toggling ──
function showRestrictedState(label) {
  domainEl.textContent = label || 'Restricted';
  enableToggle.disabled = true;
  disabledState.style.display = 'none';
  activeState.style.display = 'none';
  restrictedState.style.display = 'flex';
}

function showActiveState() {
  disabledState.style.display = 'none';
  restrictedState.style.display = 'none';
  activeState.style.display = 'flex';
  activeState.style.flexDirection = 'column';
}

function showDisabledState() {
  disabledState.style.display = 'flex';
  restrictedState.style.display = 'none';
  activeState.style.display = 'none';
}

// ── Mode switching ──
function setActiveMode(mode) {
  currentMode = mode;
  document.querySelectorAll('.mode-btn').forEach(btn => {
    btn.classList.toggle('mode-btn--active', btn.dataset.mode === mode);
  });
  modeDescText.textContent = MODE_DESCRIPTIONS[mode] || '';

  // Show/hide rewrite editor
  rewriteEditor.style.display = mode === MODES.REWRITE ? 'block' : 'none';

  // Show/hide build policy preview
  policyPreview.style.display = mode === MODES.BUILD ? 'block' : 'none';
}

let lastEvaluatedPolicy = '';

// ── Google Evaluator Mini Card ──
async function refreshPopupEvaluator() {
  let policyToEval = null;

  if (currentMode === MODES.BUILD) {
    const buildRes = await sendMessage({ action: 'getBuildPolicy', domain: currentDomain });
    policyToEval = buildRes.policyString;
  } else {
    const siteCspRes = await sendMessage({ action: 'getCurrentCSP', tabId: currentTabId });
    policyToEval = siteCspRes.csp;
  }

  lastEvaluatedPolicy = policyToEval || '';
  const verdictEl = $('evalMiniVerdict');
  if (verdictEl) {
    if (lastEvaluatedPolicy) {
      verdictEl.textContent = 'Policy ready. Click to copy & audit on csp-evaluator.withgoogle.com';
    } else {
      verdictEl.textContent = 'Click to open csp-evaluator.withgoogle.com';
    }
  }
}

// ── Violations ──
async function refreshViolations() {
  if (!currentDomain) return;
  const result = await sendMessage({ action: 'getViolations', domain: currentDomain });
  const violations = result.violations || [];
  violationCount.textContent = violations.length;

  if (violations.length === 0) {
    violationsEmpty.style.display = 'flex';
    violationsList.style.display = 'none';
    return;
  }

  violationsEmpty.style.display = 'none';
  violationsList.style.display = 'block';
  violationsList.innerHTML = '';

  // Show last 25 violations
  const toShow = violations.slice(0, 25);
  for (const v of toShow) {
    violationsList.appendChild(createViolationItem(v));
  }
}

function createViolationItem(v) {
  const li = document.createElement('li');
  li.className = 'violation-item';

  const time = new Date(v.ts || Date.now());
  const timeStr = time.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });

  const blocked = v.blockedURL || '(inline)';
  const truncated = blocked.length > 36 ? blocked.substring(0, 36) + '…' : blocked;

  li.innerHTML = `
    <span class="violation-item__time">${timeStr}</span>
    <span class="violation-item__directive">${escapeHtml(v.effectiveDirective || '—')}</span>
    <span class="violation-item__blocked" title="${escapeHtml(blocked)}">${escapeHtml(truncated)}</span>
    <span class="badge badge--${v.disposition === 'report' ? 'report' : 'enforce'}">${v.disposition === 'report' ? 'RPT' : 'ENF'}</span>
  `;

  return li;
}

// ── Build policy ──
async function refreshBuildPolicy() {
  if (!currentDomain) return;
  const result = await sendMessage({ action: 'getBuildPolicy', domain: currentDomain });
  if (result.policyString) {
    policyCode.textContent = formatPolicyDisplay(result.policyString);
  } else {
    policyCode.textContent = 'Base policy active. Navigate the site to auto-assemble.';
  }
}

function formatPolicyDisplay(policyStr) {
  return policyStr.split(';').map(d => d.trim()).filter(Boolean).join(';\n');
}

// ── Event listeners ──
enableToggle.addEventListener('change', async () => {
  if (isRestrictedPage) return;

  if (enableToggle.checked) {
    await sendMessage({ action: 'enable', tabId: currentTabId, domain: currentDomain });
    await sendMessage({ action: 'setMode', tabId: currentTabId, domain: currentDomain, mode: currentMode });
    showActiveState();
    setActiveMode(currentMode);
    await refreshViolations();
    await refreshPopupEvaluator();
    showToast('CSP Builder enabled for ' + currentDomain, 'success');
  } else {
    await sendMessage({ action: 'disable', tabId: currentTabId, domain: currentDomain });
    showDisabledState();
    showToast('CSP Builder disabled', 'warning');
  }
});

document.querySelectorAll('.mode-btn').forEach(btn => {
  btn.addEventListener('click', async () => {
    const mode = btn.dataset.mode;
    setActiveMode(mode);
    await sendMessage({ action: 'setMode', tabId: currentTabId, domain: currentDomain, mode });
    if (mode === MODES.BUILD) {
      await refreshBuildPolicy();
      showToast('Build mode: Reloading may be needed for full capture', 'success');
    }
    await refreshPopupEvaluator();
  });
});

$('clearViolations').addEventListener('click', async () => {
  await sendMessage({ action: 'clearViolations', domain: currentDomain });
  await refreshViolations();
  showToast('Violations cleared', 'success');
});

// Import site's existing CSP (#8)
$('importCurrentCSPBtn')?.addEventListener('click', async () => {
  const result = await sendMessage({ action: 'getCurrentCSP', tabId: currentTabId });
  if (result && result.csp) {
    rewritePolicyInput.value = result.csp;
    showToast('Imported site CSP meta tag!', 'success');
  } else {
    showToast('No CSP meta tag found on page', 'warning');
  }
});

// Apply rewrite and reload page (#14)
$('applyRewrite').addEventListener('click', async () => {
  const policy = rewritePolicyInput.value.trim();
  if (!policy) {
    showToast('Please enter a CSP policy first', 'warning');
    return;
  }
  const disposition = rewriteDispositionSelect.value;
  await sendMessage({
    action: 'setRewritePolicy',
    tabId: currentTabId,
    domain: currentDomain,
    policy,
    disposition,
  });
  await sendMessage({ action: 'setMode', tabId: currentTabId, domain: currentDomain, mode: 'rewrite' });
  
  showToast('Policy applied! Reloading tab...', 'success');
  setTimeout(() => {
    chrome.tabs.reload(currentTabId);
  }, 600);
});

// Copy policy
$('copyPolicy').addEventListener('click', async () => {
  const text = policyCode.textContent;
  if (!text || text.includes('Navigate the site')) {
    showToast('No policy to copy yet', 'warning');
    return;
  }
  await navigator.clipboard.writeText(text);
  showToast('Policy copied to clipboard!', 'success');
});

// Reset build policy from popup
$('resetBuildPopup')?.addEventListener('click', async () => {
  await sendMessage({ action: 'resetBuildPolicy', domain: currentDomain });
  await refreshBuildPolicy();
  await refreshPopupEvaluator();
  showToast('Build policy reset to strict baseline', 'warning');
});

// Click mini card to open in Google Evaluator Web
$('evalMiniCard')?.addEventListener('click', async () => {
  if (lastEvaluatedPolicy) {
    try {
      await navigator.clipboard.writeText(lastEvaluatedPolicy);
      showToast('Copied policy & opening Google Evaluator web tool...', 'info');
    } catch {}
  }
  chrome.tabs.create({ url: 'https://csp-evaluator.withgoogle.com/' });
});

$('openDevtools').addEventListener('click', () => {
  const btn = $('openDevtools');
  btn.textContent = 'Press F12 → Select CSP Builder tab';
  setTimeout(() => {
    btn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg> Open DevTools (F12)`;
  }, 3000);
});

// ── Real-time message listener ──
chrome.runtime.onMessage.addListener((message) => {
  if (message.domain !== currentDomain) return;

  if (message.type === 'new-violation' || message.type === 'new-resource' || message.type === 'violation-processed') {
    refreshViolations();
    if ((message.type === 'violation-processed' || message.type === 'new-resource') && currentMode === MODES.BUILD) {
      if (message.builtPolicy) {
        policyCode.textContent = formatPolicyDisplay(message.builtPolicy);
      }
    }
    refreshPopupEvaluator();
  }
});

// ── Helpers with timeout (#20) ──
function sendMessage(msg, timeoutMs = 3000) {
  return new Promise((resolve) => {
    let responded = false;
    const timer = setTimeout(() => {
      if (!responded) {
        responded = true;
        console.warn('CSP Builder: sendMessage timeout for', msg.action);
        resolve({});
      }
    }, timeoutMs);

    try {
      chrome.runtime.sendMessage(msg, (response) => {
        if (responded) return;
        responded = true;
        clearTimeout(timer);
        if (chrome.runtime.lastError) {
          console.warn('CSP Builder runtime error:', chrome.runtime.lastError.message);
          resolve({});
        } else {
          resolve(response || {});
        }
      });
    } catch (err) {
      if (!responded) {
        responded = true;
        clearTimeout(timer);
        console.error('CSP Builder sendMessage catch:', err);
        resolve({});
      }
    }
  });
}

function showToast(message, type = 'info') {
  if (!toastContainer) return;
  const el = document.createElement('div');
  el.className = `toast toast--${type}`;
  el.textContent = message;
  toastContainer.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 200ms ease';
    setTimeout(() => el.remove(), 200);
  }, 2200);
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

// ── Boot ──
init();
