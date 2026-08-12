/**
 * DevTools Hash Calculator & SRI Tool Tab Module
 */

import { $, showToast } from './shared.js';
import { calculateHash, calculateSRI } from '../../lib/hash-calculator.js';

export function setupHashToolTab() {
  const input = $('hashInput');
  const sha256Input = $('hashSha256');
  const sha384Input = $('hashSha384');
  const sha512Input = $('hashSha512');
  const sriInput = $('hashSri');

  if (!input) return;

  const updateHashes = async () => {
    const content = input.value;
    if (!content) {
      sha256Input.value = '';
      sha384Input.value = '';
      sha512Input.value = '';
      sriInput.value = '';
      return;
    }

    try {
      const [h256, h384, h512, sri] = await Promise.all([
        calculateHash(content, 'sha256'),
        calculateHash(content, 'sha384'),
        calculateHash(content, 'sha512'),
        calculateSRI(content, 'sha384'),
      ]);

      sha256Input.value = h256;
      sha384Input.value = h384;
      sha512Input.value = h512;
      sriInput.value = `integrity="${sri}"`;
    } catch (err) {
      console.error('Hash calculation error:', err);
    }
  };

  input.addEventListener('input', updateHashes);

  document.querySelectorAll('.copy-hash-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const targetId = btn.dataset.target;
      const targetInput = $(targetId);
      if (targetInput && targetInput.value) {
        await navigator.clipboard.writeText(targetInput.value);
        showToast('Hash copied to clipboard!', 'success');
      } else {
        showToast('No hash to copy', 'warning');
      }
    });
  });
}
