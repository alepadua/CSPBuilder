/**
 * DevTools Built Policy (Auto-Assembly) Tab Module
 */

import { state, $, escapeHtml, showToast, sendMessage, getGradeColor, switchTab, tabCallbacks } from './shared.js';
import { serialize, removeSource, getSecurityScore, minimizePolicy } from '../../lib/csp-parser.js';

export function setupBuiltTab() {
  // Register tab callback
  tabCallbacks.refreshBuiltPolicy = refreshBuiltPolicy;

  const toggleLeanBtn = $('btnToggleLeanBuilt');
  if (toggleLeanBtn) {
    toggleLeanBtn.classList.toggle('btn--active-toggle', state.leanBuiltMode);
    toggleLeanBtn.addEventListener('click', () => {
      state.leanBuiltMode = !state.leanBuiltMode;
      toggleLeanBtn.textContent = state.leanBuiltMode ? '✨ Lean Policy: ON' : '✨ Lean Policy: OFF';
      toggleLeanBtn.classList.toggle('btn--active-toggle', state.leanBuiltMode);
      refreshBuiltPolicy();
      showToast(
        state.leanBuiltMode
          ? 'Lean Mode ON: Directives covered by default-src are omitted'
          : 'Lean Mode OFF: Showing all explicit directives',
        'info'
      );
    });
  }

  $('resetBuild').addEventListener('click', async () => {
    await sendMessage({ action: 'resetBuildPolicy', domain: state.currentDomain });
    await refreshBuiltPolicy();
    showToast('Build policy reset to fresh baseline', 'warning');
  });

  $('copyBuiltPolicy').addEventListener('click', async () => {
    const result = await sendMessage({ action: 'getBuildPolicy', domain: state.currentDomain });
    if (result.policy) {
      const map = new Map();
      for (const [k, v] of Object.entries(result.policy)) map.set(k, [...v]);
      const policyToCopy = serialize(map, { lean: state.leanBuiltMode });
      await navigator.clipboard.writeText(policyToCopy);
      showToast(state.leanBuiltMode ? 'Lean built policy copied!' : 'Full built policy copied!', 'success');
    } else {
      showToast('No built policy to copy', 'warning');
    }
  });

  $('transferToEditor').addEventListener('click', async () => {
    const result = await sendMessage({ action: 'getBuildPolicy', domain: state.currentDomain });
    if (result.policy) {
      state.editorMap = new Map();
      for (const [k, v] of Object.entries(result.policy)) {
        state.editorMap.set(k, [...v]);
      }
      if (state.leanBuiltMode) {
        state.editorMap = minimizePolicy(state.editorMap);
      }
      tabCallbacks.renderEditor();
      switchTab('editor');
      showToast('Transferred built policy to Editor for fine-tuning!', 'success');
    } else {
      showToast('No built policy available to transfer', 'warning');
    }
  });

  // Jump to official Google CSP Evaluator directly from Built Policy
  $('evalBuiltPolicyBtn').addEventListener('click', async () => {
    const result = await sendMessage({ action: 'getBuildPolicy', domain: state.currentDomain });
    if (result.policy) {
      const map = new Map();
      for (const [k, v] of Object.entries(result.policy)) map.set(k, [...v]);
      const policyStr = serialize(map, { lean: state.leanBuiltMode });
      try {
        await navigator.clipboard.writeText(policyStr);
        showToast('Policy copied to clipboard! Opening Google CSP Evaluator...', 'success');
      } catch {}
      window.open('https://csp-evaluator.withgoogle.com/', '_blank');
    } else {
      showToast('No built policy generated yet', 'warning');
    }
  });
}

export async function refreshBuiltPolicy() {
  if (!state.currentDomain) return;
  const result = await sendMessage({ action: 'getBuildPolicy', domain: state.currentDomain });
  const container = $('builtDirectives');

  if (!result.policy) {
    container.innerHTML = '<p class="text-tertiary" style="padding:20px;text-align:center">Assembling policy from observed site requests...</p>';
    $('scoreValue').textContent = '—';
    $('scoreGrade').textContent = '—';
    return;
  }

  const rawMap = new Map();
  for (const [k, v] of Object.entries(result.policy)) {
    rawMap.set(k, [...v]);
  }

  const displayMap = state.leanBuiltMode ? minimizePolicy(rawMap) : rawMap;
  const omittedDirectives = [];
  if (state.leanBuiltMode) {
    for (const [k] of rawMap) {
      if (!displayMap.has(k)) {
        omittedDirectives.push(k);
      }
    }
  }

  const { score, grade } = getSecurityScore(displayMap);
  $('scoreValue').textContent = score;
  $('scoreGrade').textContent = grade;
  $('scoreGrade').style.background = getGradeColor(grade);
  $('scoreGrade').style.color = '#fff';

  const noticeEl = $('builtLeanNotice');
  if (noticeEl) {
    if (state.leanBuiltMode && omittedDirectives.length > 0) {
      noticeEl.innerHTML = `<strong>✨ Lean Mode Active:</strong> ${omittedDirectives.length} directive(s) omitted because they inherit directly from <code>default-src 'self'</code>.`;
    } else if (state.leanBuiltMode) {
      noticeEl.innerHTML = `<strong>✨ Lean Mode Active:</strong> All active directives are concise and non-redundant.`;
    } else {
      noticeEl.innerHTML = `Showing all explicit directives. Toggle Lean Policy to prune redundant fallback entries.`;
    }
  }

  container.innerHTML = '';

  if (state.leanBuiltMode && omittedDirectives.length > 0) {
    const leanInfoCard = document.createElement('div');
    leanInfoCard.className = 'lean-omitted-card';
    leanInfoCard.innerHTML = `
      <span>🛡️ <strong>Covered by default-src 'self':</strong></span>
      <div class="lean-omitted-pills">
        ${omittedDirectives.map(d => `<span class="lean-omitted-pill">${escapeHtml(d)}</span>`).join('')}
      </div>
    `;
    container.appendChild(leanInfoCard);
  }

  for (const [directive, values] of displayMap) {
    const div = document.createElement('div');
    div.className = 'built-dir';

    const nameEl = document.createElement('div');
    nameEl.className = 'built-dir__name';
    nameEl.textContent = directive;

    const sourcesEl = document.createElement('div');
    sourcesEl.className = 'built-dir__sources';

    for (const val of values) {
      const chip = document.createElement('span');
      chip.className = 'built-dir__source';
      if (val.includes('unsafe')) chip.classList.add('built-dir__source--unsafe');

      const text = document.createElement('span');
      text.textContent = val;
      chip.appendChild(text);

      if (values.length > 1 || val !== "'none'") {
        const removeBtn = document.createElement('button');
        removeBtn.className = 'built-dir__remove-source';
        removeBtn.textContent = '✕';
        removeBtn.title = `Reject ${val} from ${directive}`;
        removeBtn.addEventListener('click', async () => {
          removeSource(rawMap, directive, val);
          const updatedObj = {};
          for (const [k, v] of rawMap) updatedObj[k] = v;
          await sendMessage({ action: 'setBuildPolicyDirect', domain: state.currentDomain, policy: updatedObj });
          await refreshBuiltPolicy();
          showToast(`Removed ${val} from ${directive}`, 'info');
        });
        chip.appendChild(removeBtn);
      }

      sourcesEl.appendChild(chip);
    }

    div.appendChild(nameEl);
    div.appendChild(sourcesEl);
    container.appendChild(div);
  }
}
