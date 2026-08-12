/**
 * Build Engine — Auto-assembles a CSP from observed violations and captured network/DOM resources.
 */

import { parse, serialize, addSource, extractOrigin } from '../lib/csp-parser.js';

/**
 * The baseline policy used in Build mode.
 * Lean (enxuta) baseline: directives covered by default-src 'self' (fonts, scripts, styles,
 * media, connect, workers) fall back seamlessly, keeping the policy clean and readable.
 */
export const STRICT_BASE_POLICY =
  "default-src 'self'; " +
  "img-src 'self' data:; " +
  "object-src 'none'; " +
  "base-uri 'self'; " +
  "form-action 'self'; " +
  "frame-ancestors 'none'; " +
  "upgrade-insecure-requests";

/**
 * Process a CSP violation and update the built policy map.
 */
export function processViolation(policyMap, violation, siteDomain = null) {
  const { effectiveDirective, blockedURL } = violation;

  if (!effectiveDirective) {
    return { policyMap, added: null, warning: 'No effective directive in violation.' };
  }

  let source;
  let warning = null;

  if (!blockedURL || blockedURL === '' || blockedURL === 'inline') {
    source = "'unsafe-inline'";
    warning = `'unsafe-inline' required for inline content in ${effectiveDirective}. Consider hashes or nonces.`;
  } else if (blockedURL === 'eval') {
    source = "'unsafe-eval'";
    warning = `'unsafe-eval' required for eval() in ${effectiveDirective}.`;
  } else if (blockedURL === 'wasm-eval') {
    source = "'wasm-unsafe-eval'";
  } else if (blockedURL.startsWith('data:')) {
    source = 'data:';
    if (effectiveDirective.includes('script')) {
      warning = `'data:' in ${effectiveDirective} can be a security risk.`;
    }
  } else if (blockedURL.startsWith('blob:')) {
    source = 'blob:';
  } else {
    source = extractOrigin(blockedURL);
    if (siteDomain && isSameOrigin(source, siteDomain)) {
      source = "'self'";
    }
  }

  const currentValues = policyMap.get(effectiveDirective) || [];
  if (currentValues.includes(source)) {
    return { policyMap, added: null, warning: null };
  }

  addSource(policyMap, effectiveDirective, source);

  return {
    policyMap,
    added: { directive: effectiveDirective, source },
    warning,
  };
}

/**
 * Process an observed resource (network request, script, font, image, etc.)
 * into the policy map.
 */
export function processResource(policyMap, resource, siteDomain = null) {
  const { effectiveDirective, resourceURL, initiatorType, sample } = resource;

  const directive = effectiveDirective || mapInitiatorToDirective(initiatorType, resourceURL);
  if (!directive) return { policyMap, added: null, warning: null };

  let source;
  let warning = null;

  if (resourceURL === 'inline' || initiatorType === 'inline-script' || initiatorType === 'inline-style') {
    source = "'unsafe-inline'";
    warning = `'unsafe-inline' detected in ${directive} (${initiatorType}).`;
  } else if (resourceURL.startsWith('data:')) {
    source = 'data:';
  } else if (resourceURL.startsWith('blob:')) {
    source = 'blob:';
  } else {
    source = extractOrigin(resourceURL);
    if (siteDomain && isSameOrigin(source, siteDomain)) {
      source = "'self'";
    }
  }

  const currentValues = policyMap.get(directive) || [];
  if (currentValues.includes(source)) {
    return { policyMap, added: null, warning: null };
  }

  addSource(policyMap, directive, source);

  return {
    policyMap,
    added: { directive, source },
    warning,
  };
}

function isSameOrigin(origin, siteDomain) {
  try {
    if (origin === "'self'") return true;
    const u = new URL(origin.startsWith('http') ? origin : `https://${origin}`);
    return u.hostname === siteDomain || u.hostname.endsWith(`.${siteDomain}`);
  } catch {
    return origin.includes(siteDomain);
  }
}

function mapInitiatorToDirective(initiatorType, url) {
  switch (initiatorType) {
    case 'script':
    case 'inline-script':
      return 'script-src-elem';
    case 'link':
    case 'css':
    case 'inline-style':
      if (url && (url.includes('.css') || url.includes('fonts.googleapis.com'))) return 'style-src-elem';
      if (url && (url.includes('.woff') || url.includes('.ttf'))) return 'font-src';
      return 'style-src-elem';
    case 'img':
    case 'image':
      return 'img-src';
    case 'fetch':
    case 'xmlhttprequest':
    case 'beacon':
      return 'connect-src';
    case 'iframe':
    case 'frame':
      return 'frame-src';
    case 'audio':
    case 'video':
      return 'media-src';
    case 'form':
      return 'form-action';
    default:
      if (url && url.match(/\.(js|mjs)($|\?)/i)) return 'script-src-elem';
      if (url && url.match(/\.css($|\?)/i)) return 'style-src-elem';
      if (url && url.match(/\.(woff2?|ttf|otf|eot)($|\?)/i)) return 'font-src';
      if (url && url.match(/\.(png|jpe?g|gif|svg|webp|ico)($|\?)/i)) return 'img-src';
      return 'connect-src';
  }
}

/**
 * Create a fresh build policy map from the base template.
 */
export function createFreshBuildPolicy() {
  return parse(STRICT_BASE_POLICY);
}

/**
 * Get the current built policy as a header string.
 * @param {Map<string, string[]>} policyMap
 * @param {object} [options]
 * @param {boolean} [options.lean=true] - Defaults to lean (enxuta) policy
 */
export function getBuiltPolicyString(policyMap, options = { lean: true }) {
  return serialize(policyMap, options);
}

/**
 * Serialize the policy map to a storable object (for chrome.storage).
 */
export function policyMapToObject(map) {
  const obj = {};
  for (const [key, values] of map) {
    obj[key] = [...values];
  }
  return obj;
}

/**
 * Restore a policy map from a stored object.
 */
export function objectToPolicyMap(obj) {
  const map = new Map();
  for (const [key, values] of Object.entries(obj)) {
    map.set(key, [...values]);
  }
  return map;
}
