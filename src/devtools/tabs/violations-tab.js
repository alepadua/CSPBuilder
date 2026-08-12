/**
 * DevTools Violations & Requests Stream Tab Module
 */

import { state, $, escapeHtml, showToast, sendMessage, getCategoryForDirective, tabCallbacks } from './shared.js';

export function setupViolationsTab() {
  // Register tab callback
  tabCallbacks.refreshViolations = refreshViolations;
  tabCallbacks.renderViolations = renderViolations;

  $('violationFilter').addEventListener('input', (e) => {
    state.filterText = e.target.value.toLowerCase().trim();
    renderViolations();
  });

  document.querySelectorAll('.filter-chip').forEach(chip => {
    chip.addEventListener('click', () => {
      document.querySelectorAll('.filter-chip').forEach(c => c.classList.remove('filter-chip--active'));
      chip.classList.add('filter-chip--active');
      state.activeFilterCategory = chip.dataset.filter;
      renderViolations();
    });
  });

  $('clearAllViolations').addEventListener('click', async () => {
    await sendMessage({ action: 'clearViolations', domain: state.currentDomain });
    state.violations = [];
    state.selectedViolationId = null;
    $('violationDetail').style.display = 'none';
    renderViolations();
    await tabCallbacks.refreshBuiltPolicy();
    showToast('All captured requests cleared', 'success');
  });

  $('exportViolations').addEventListener('click', () => {
    if (state.violations.length === 0) {
      showToast('No requests/violations to export', 'warning');
      return;
    }
    const blob = new Blob([JSON.stringify(state.violations, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `csp-traffic-${state.currentDomain || 'log'}-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Requests exported to JSON', 'success');
  });

  $('closeDetail').addEventListener('click', () => {
    $('violationDetail').style.display = 'none';
    state.selectedViolationId = null;
    document.querySelectorAll('.vt-row--selected').forEach(r => r.classList.remove('vt-row--selected'));
  });

  document.querySelectorAll('.violation-detail__tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.violation-detail__tab').forEach(t => t.classList.remove('violation-detail__tab--active'));
      tab.classList.add('violation-detail__tab--active');
      $('detailParsed').style.display = tab.dataset.view === 'parsed' ? 'block' : 'none';
      $('detailRaw').style.display = tab.dataset.view === 'raw' ? 'block' : 'none';
    });
  });
}

export async function refreshViolations() {
  if (!state.currentDomain) return;
  const result = await sendMessage({ action: 'getViolations', domain: state.currentDomain });
  state.violations = result.violations || [];
  renderViolations();
}

export function renderViolations() {
  const body = $('violationsTableBody');
  const empty = $('dtViolationsEmpty');
  $('panelCounter').textContent = `${state.violations.length} request${state.violations.length !== 1 ? 's' : ''}`;

  updateViolationStats();

  let filtered = state.violations;

  if (state.activeFilterCategory !== 'all') {
    if (state.activeFilterCategory === 'violation') {
      filtered = filtered.filter(v => v.disposition === 'enforce' || v.disposition === 'report');
    } else if (state.activeFilterCategory === 'script') {
      filtered = filtered.filter(v => (v.effectiveDirective || '').includes('script'));
    } else if (state.activeFilterCategory === 'style') {
      filtered = filtered.filter(v => (v.effectiveDirective || '').includes('style'));
    } else if (state.activeFilterCategory === 'img') {
      filtered = filtered.filter(v => (v.effectiveDirective || '').includes('img'));
    } else if (state.activeFilterCategory === 'font') {
      filtered = filtered.filter(v => (v.effectiveDirective || '').includes('font'));
    } else if (state.activeFilterCategory === 'connect') {
      filtered = filtered.filter(v => (v.effectiveDirective || '').includes('connect'));
    }
  }

  if (state.filterText) {
    filtered = filtered.filter(v =>
      (v.effectiveDirective || '').toLowerCase().includes(state.filterText) ||
      (v.blockedURL || '').toLowerCase().includes(state.filterText) ||
      (v.sample || '').toLowerCase().includes(state.filterText)
    );
  }

  if (filtered.length === 0) {
    body.innerHTML = '';
    body.appendChild(empty);
    empty.style.display = 'block';
    return;
  }

  empty.style.display = 'none';
  body.innerHTML = '';

  for (const v of filtered.slice(0, 300)) {
    const row = document.createElement('div');
    row.className = 'vt-row';
    if (v.id && v.id === state.selectedViolationId) {
      row.classList.add('vt-row--selected');
    }

    const time = new Date(v.ts || Date.now());
    const timeStr = time.toLocaleTimeString('en-US', { hour12: false });
    const blocked = v.blockedURL || '(inline)';
    const truncated = blocked.length > 55 ? blocked.substring(0, 55) + '…' : blocked;
    const cat = getCategoryForDirective(v.effectiveDirective);

    let badgeClass = 'badge--info';
    let badgeLabel = 'OBSERVED';
    if (v.disposition === 'enforce') { badgeClass = 'badge--error'; badgeLabel = 'BLOCKED'; }
    else if (v.disposition === 'report') { badgeClass = 'badge--report'; badgeLabel = 'REPORT'; }
    else if (v.disposition === 'network') { badgeClass = 'badge--success'; badgeLabel = 'NETWORK'; }

    row.innerHTML = `
      <span class="vt-row__time">${timeStr}</span>
      <span class="vt-row__directive" data-cat="${cat}">${escapeHtml(v.effectiveDirective || '—')}</span>
      <span class="vt-row__blocked" title="${escapeHtml(blocked)}">${escapeHtml(truncated)}</span>
      <span class="vt-row__disp"><span class="badge ${badgeClass}">${badgeLabel}</span></span>
    `;

    row.addEventListener('click', () => {
      state.selectedViolationId = v.id;
      document.querySelectorAll('.vt-row--selected').forEach(r => r.classList.remove('vt-row--selected'));
      row.classList.add('vt-row--selected');
      showViolationDetail(v);
    });

    body.appendChild(row);
  }
}

export function updateViolationStats() {
  $('vstatTotal').textContent = state.violations.length;

  const origins = new Set();
  const directiveCounts = {};

  for (const v of state.violations) {
    if (v.blockedURL && v.blockedURL.startsWith('http')) {
      try {
        origins.add(new URL(v.blockedURL).origin);
      } catch {
        origins.add(v.blockedURL);
      }
    } else if (v.blockedURL) {
      origins.add(v.blockedURL);
    }

    const d = v.effectiveDirective || 'other';
    directiveCounts[d] = (directiveCounts[d] || 0) + 1;
  }

  $('vstatOrigins').textContent = origins.size;

  const topDirectivesContainer = $('vstatTopDirectives');
  topDirectivesContainer.innerHTML = '';

  const sortedDirectives = Object.entries(directiveCounts)
    .sort(([, a], [, b]) => b - a)
    .slice(0, 4);

  for (const [dir, count] of sortedDirectives) {
    const chip = document.createElement('span');
    chip.className = 'vstat-chip';
    chip.innerHTML = `${escapeHtml(dir)}: <span class="vstat-chip-count">${count}</span>`;
    topDirectivesContainer.appendChild(chip);
  }
}

export function showViolationDetail(v) {
  const detail = $('violationDetail');
  detail.style.display = 'flex';

  const table = $('detailTable');
  const fields = [
    ['Effective Directive', v.effectiveDirective],
    ['Resource URL / Origin', v.blockedURL || '(inline)'],
    ['Document URL', v.documentURL],
    ['Disposition / Status', v.disposition],
    ['Status Code / Initiator', v.statusCode || v.initiatorType || '—'],
    ['Sample Content', v.sample || '—'],
    ['Original Policy', v.originalPolicy || '—'],
    ['Timestamp', new Date(v.ts || Date.now()).toISOString()],
  ];

  table.innerHTML = fields.map(([k, val]) =>
    `<tr><td>${k}</td><td>${escapeHtml(String(val || ''))}</td></tr>`
  ).join('');

  $('detailRawJson').textContent = JSON.stringify(v, null, 2);
}
