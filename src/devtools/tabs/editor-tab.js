/**
 * DevTools Policy Editor Tab Module
 */

import { state, $, escapeHtml, showToast, sendMessage, setMode, tabCallbacks } from './shared.js';
import { parse, serialize, validate, formatForServer, minimizePolicy } from '../../lib/csp-parser.js';
import { DIRECTIVES, DIRECTIVE_CATEGORIES, CSP_KEYWORDS, CSP_SCHEMES } from '../../lib/csp-directives-meta.js';

let activeAutocompleteBox = null;

export function setupEditorTab() {
  // Register tab callback
  tabCallbacks.renderEditor = renderEditor;

  populateDirectiveDropdown();

  state.editorMap = parse("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
  renderEditor();

  $('addDirective').addEventListener('click', () => {
    const select = $('newDirectiveSelect');
    const chosen = select.value;
    if (!chosen) return;

    if (!state.editorMap.has(chosen)) {
      state.editorMap.set(chosen, ["'self'"]);
      renderEditor();
      showToast(`Added directive: ${chosen}`, 'info');
    } else {
      showToast(`Directive ${chosen} is already in the policy`, 'warning');
    }
  });

  $('btnMakeEditorLean')?.addEventListener('click', () => {
    const initialCount = state.editorMap.size;
    state.editorMap = minimizePolicy(state.editorMap);
    const prunedCount = initialCount - state.editorMap.size;
    renderEditor();
    if (prunedCount > 0) {
      showToast(`Optimized! Pruned ${prunedCount} redundant directive(s) covered by default-src`, 'success');
    } else {
      showToast('Policy is already optimal (no redundant directives)', 'info');
    }
  });

  $('importCurrentCSPEditor').addEventListener('click', async () => {
    const result = await sendMessage({ action: 'getCurrentCSP', tabId: state.currentTabId });
    if (result && result.csp) {
      state.editorMap = parse(result.csp);
      renderEditor();
      showToast('Imported CSP meta tag from current page!', 'success');
    } else {
      showToast('No CSP meta tag detected on current page', 'warning');
    }
  });

  $('editorCopy').addEventListener('click', async () => {
    const format = $('editorFormat').value;
    const text = formatForServer(state.editorMap, format);
    await navigator.clipboard.writeText(text);
    showToast('Policy copied to clipboard!', 'success');
  });

  $('evalEditorPolicyBtn').addEventListener('click', async () => {
    const policy = serialize(state.editorMap);
    try {
      await navigator.clipboard.writeText(policy);
      showToast('Policy copied to clipboard! Opening Google CSP Evaluator...', 'success');
    } catch {}
    window.open('https://csp-evaluator.withgoogle.com/', '_blank');
  });

  $('editorApply').addEventListener('click', async () => {
    const policy = serialize(state.editorMap);
    await sendMessage({
      action: 'setRewritePolicy',
      tabId: state.currentTabId,
      domain: state.currentDomain,
      policy,
      disposition: 'enforce',
    });
    await setMode('rewrite');

    showToast('Candidate policy applied! Reloading inspected tab...', 'success');
    setTimeout(() => {
      chrome.devtools.inspectedWindow.reload();
    }, 500);
  });

  $('editorFormat').addEventListener('change', () => updateEditorPreview());
}

export function populateDirectiveDropdown() {
  const select = $('newDirectiveSelect');
  select.innerHTML = '';

  const categories = {
    [DIRECTIVE_CATEGORIES.FETCH]: 'Fetch Directives',
    [DIRECTIVE_CATEGORIES.DOCUMENT]: 'Document Directives',
    [DIRECTIVE_CATEGORIES.NAVIGATION]: 'Navigation Directives',
    [DIRECTIVE_CATEGORIES.REPORTING]: 'Reporting Directives',
    [DIRECTIVE_CATEGORIES.PROTOCOL]: 'Protocol Directives',
  };

  for (const [catKey, catLabel] of Object.entries(categories)) {
    const group = document.createElement('optgroup');
    group.label = catLabel;

    for (const [dirName, meta] of Object.entries(DIRECTIVES)) {
      if (meta.category === catKey && !meta.deprecated) {
        const opt = document.createElement('option');
        opt.value = dirName;
        opt.textContent = dirName;
        group.appendChild(opt);
      }
    }
    select.appendChild(group);
  }
}

export function renderEditor() {
  const container = $('editorDirectives');
  container.innerHTML = '';

  for (const [directive, values] of state.editorMap) {
    const row = document.createElement('div');
    row.className = 'dir-row';

    const nameEl = document.createElement('span');
    nameEl.className = 'dir-row__name';
    nameEl.textContent = directive;

    const valuesEl = document.createElement('input');
    valuesEl.className = 'dir-row__values';
    valuesEl.type = 'text';
    valuesEl.value = values.join(' ');
    valuesEl.dataset.directive = directive;

    valuesEl.addEventListener('input', (e) => {
      const newValues = e.target.value.split(/\s+/).filter(Boolean);
      state.editorMap.set(directive, newValues);
      updateEditorPreview();
      showAutocomplete(valuesEl, directive);
    });

    valuesEl.addEventListener('focus', () => {
      showAutocomplete(valuesEl, directive);
    });

    const removeBtn = document.createElement('button');
    removeBtn.className = 'dir-row__remove';
    removeBtn.textContent = '✕';
    removeBtn.title = 'Remove directive';
    removeBtn.addEventListener('click', () => {
      state.editorMap.delete(directive);
      renderEditor();
    });

    row.appendChild(nameEl);
    row.appendChild(valuesEl);
    row.appendChild(removeBtn);
    container.appendChild(row);
  }

  updateEditorPreview();
}

export function showAutocomplete(inputEl, directive) {
  closeAutocomplete();

  const currentVal = inputEl.value;
  const tokens = currentVal.split(/\s+/);
  const lastToken = tokens[tokens.length - 1] || '';

  const suggestions = [...CSP_KEYWORDS, ...CSP_SCHEMES];
  for (const v of state.violations) {
    if (v.blockedURL && v.blockedURL.startsWith('http')) {
      try {
        const origin = new URL(v.blockedURL).origin;
        if (!suggestions.includes(origin)) suggestions.push(origin);
      } catch {}
    }
  }

  const matches = suggestions.filter(s =>
    s.toLowerCase().includes(lastToken.toLowerCase()) && !tokens.includes(s)
  ).slice(0, 6);

  if (matches.length === 0 || (!lastToken && matches.length === 0)) return;

  const box = document.createElement('div');
  box.className = 'autocomplete-box';

  const rect = inputEl.getBoundingClientRect();
  box.style.top = `${rect.bottom + window.scrollY}px`;
  box.style.left = `${rect.left + window.scrollX}px`;
  box.style.width = `${Math.min(rect.width, 320)}px`;

  for (const match of matches) {
    const item = document.createElement('div');
    item.className = 'autocomplete-item';
    item.textContent = match;
    item.addEventListener('mousedown', (e) => {
      e.preventDefault();
      tokens[tokens.length - 1] = match;
      inputEl.value = tokens.join(' ') + ' ';
      state.editorMap.set(directive, inputEl.value.split(/\s+/).filter(Boolean));
      updateEditorPreview();
      closeAutocomplete();
      inputEl.focus();
    });
    box.appendChild(item);
  }

  document.body.appendChild(box);
  activeAutocompleteBox = box;

  inputEl.addEventListener('blur', () => {
    setTimeout(closeAutocomplete, 150);
  }, { once: true });
}

export function closeAutocomplete() {
  if (activeAutocompleteBox) {
    activeAutocompleteBox.remove();
    activeAutocompleteBox = null;
  }
}

export function updateEditorPreview() {
  const format = $('editorFormat').value;
  $('editorPreview').textContent = formatForServer(state.editorMap, format);

  const warnings = validate(state.editorMap);
  const warningsEl = $('editorWarnings');
  warningsEl.innerHTML = warnings.map(w => `
    <div class="warning-item warning-item--${w.severity}">
      <span>${w.severity === 'error' ? '⛔' : w.severity === 'warning' ? '⚠️' : 'ℹ️'}</span>
      <span><strong>${escapeHtml(w.directive)}:</strong> ${escapeHtml(w.message)}</span>
    </div>
  `).join('');
}
