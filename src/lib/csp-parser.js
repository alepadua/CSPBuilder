/**
 * CSP Parser — Parse, serialize, validate, and score CSP header strings.
 */

import { DIRECTIVES, DEFAULT_SRC_FALLBACKS, CSP_KEYWORDS } from './csp-directives-meta.js';

/**
 * Parse a CSP header string into a Map<string, string[]>.
 * @param {string} headerString - The raw CSP header value.
 * @returns {Map<string, string[]>} Parsed directives map.
 */
export function parse(headerString) {
  const map = new Map();
  if (!headerString || typeof headerString !== 'string') return map;

  const directives = headerString.split(';').map(d => d.trim()).filter(Boolean);

  for (const directive of directives) {
    const parts = directive.split(/\s+/);
    const name = parts[0].toLowerCase();
    const values = parts.slice(1);
    map.set(name, values);
  }

  return map;
}

/**
 * Directives that NEVER fall back to default-src (must remain explicit).
 */
export const NON_FALLBACK_DIRECTIVES = new Set([
  'base-uri',
  'form-action',
  'frame-ancestors',
  'navigate-to',
  'report-uri',
  'report-to',
  'sandbox',
  'require-trusted-types-for',
  'trusted-types',
  'upgrade-insecure-requests',
  'block-all-mixed-content',
]);

/**
 * Checks if two string arrays contain the exact same set of values.
 */
function areValuesEqual(arr1, arr2) {
  if (!arr1 || !arr2) return false;
  if (arr1.length !== arr2.length) return false;
  const s1 = new Set(arr1);
  return arr2.every(item => s1.has(item));
}

/**
 * Checks whether a directive is redundant given the current policy map or default-src values.
 * E.g., if default-src is 'self', then font-src 'self', media-src 'self',
 * connect-src 'self', etc. are completely redundant and omitted for a leaner policy.
 * 
 * @param {string} directive - Directive name (e.g. 'font-src', 'connect-src')
 * @param {string[]} values - Directive values
 * @param {Map<string, string[]> | Array<string> | object} mapOrContext - Full policy map or default values
 * @returns {boolean} True if directive is redundant with its fallback parent
 */
export function isDirectiveRedundant(directive, values, mapOrContext) {
  // Directives that never fall back cannot be redundant with default-src
  if (NON_FALLBACK_DIRECTIVES.has(directive)) {
    return false;
  }

  // default-src itself cannot be redundant
  if (directive === 'default-src') {
    return false;
  }

  let defaultValues = null;
  let scriptParentValues = null;
  let styleParentValues = null;

  if (mapOrContext instanceof Map) {
    defaultValues = mapOrContext.get('default-src');
    scriptParentValues = mapOrContext.get('script-src');
    styleParentValues = mapOrContext.get('style-src');
  } else if (Array.isArray(mapOrContext)) {
    defaultValues = mapOrContext;
  } else if (mapOrContext && typeof mapOrContext === 'object') {
    defaultValues = mapOrContext['default-src'];
    scriptParentValues = mapOrContext['script-src'];
    styleParentValues = mapOrContext['style-src'];
  }

  // Special safety checks: 'none' in object-src or frame-src is more restrictive than default-src 'self'
  if (directive === 'object-src' && values.includes("'none'")) {
    if (!defaultValues || !defaultValues.includes("'none'")) {
      return false; // Keep object-src 'none' for plugin lockdown
    }
  }
  if (directive === 'frame-src' && values.includes("'none'")) {
    if (!defaultValues || !defaultValues.includes("'none'")) {
      return false; // Keep frame-src 'none' for framing lockdown
    }
  }
  if (directive === 'script-src-attr' && values.includes("'none'")) {
    return false; // Keep inline script attribute lockdown
  }
  if (directive === 'style-src-attr' && values.includes("'none'")) {
    return false; // Keep inline style attribute lockdown
  }

  // Check sub-directive fallbacks (script-src-elem -> script-src, style-src-elem -> style-src)
  if (directive === 'script-src-elem') {
    const parentValues = scriptParentValues || defaultValues;
    if (parentValues && areValuesEqual(values, parentValues)) {
      return true;
    }
  }
  if (directive === 'style-src-elem') {
    const parentValues = styleParentValues || defaultValues;
    if (parentValues && areValuesEqual(values, parentValues)) {
      return true;
    }
  }

  // Check direct default-src fallback
  if (defaultValues && DEFAULT_SRC_FALLBACKS.includes(directive)) {
    if (areValuesEqual(values, defaultValues)) {
      return true;
    }
  }

  return false;
}

/**
 * Creates a minimized, lean (enxuta) version of the CSP policy map
 * by removing directives whose behavior is completely covered by default-src or parent directives.
 * @param {Map<string, string[]> | string} input - Policy map or CSP string
 * @returns {Map<string, string[]>} Minimized policy map
 */
export function minimizePolicy(input) {
  const map = typeof input === 'string' ? parse(input) : new Map(input);
  const leanMap = new Map();

  for (const [directive, values] of map) {
    if (!isDirectiveRedundant(directive, values, map)) {
      leanMap.set(directive, [...values]);
    }
  }

  return leanMap;
}

/**
 * Serialize a directives map back to a CSP header string.
 * @param {Map<string, string[]>} map - Parsed directives map.
 * @param {object} [options]
 * @param {boolean} [options.multiline=false] - If true, each directive on its own line.
 * @param {boolean} [options.lean=false] - If true, minimizes redundant default-src directives.
 * @returns {string} CSP header string.
 */
export function serialize(map, options = {}) {
  const targetMap = options.lean ? minimizePolicy(map) : map;
  const parts = [];
  for (const [directive, values] of targetMap) {
    if (values.length > 0) {
      parts.push(`${directive} ${values.join(' ')}`);
    } else {
      parts.push(directive);
    }
  }
  const separator = options.multiline ? ';\n' : '; ';
  return parts.join(separator) + (parts.length ? ';' : '');
}

/**
 * Add a source value to a directive.
 * @param {Map<string, string[]>} map
 * @param {string} directive
 * @param {string} source
 * @returns {Map<string, string[]>} The mutated map.
 */
export function addSource(map, directive, source) {
  if (!map.has(directive)) {
    map.set(directive, []);
  }
  const values = map.get(directive);
  // Remove 'none' if we're adding a real source
  if (source !== "'none'") {
    const noneIdx = values.indexOf("'none'");
    if (noneIdx !== -1) values.splice(noneIdx, 1);
  }
  if (!values.includes(source)) {
    values.push(source);
  }
  return map;
}

/**
 * Remove a source value from a directive.
 * @param {Map<string, string[]>} map
 * @param {string} directive
 * @param {string} source
 * @returns {Map<string, string[]>} The mutated map.
 */
export function removeSource(map, directive, source) {
  if (!map.has(directive)) return map;
  const values = map.get(directive);
  const idx = values.indexOf(source);
  if (idx !== -1) values.splice(idx, 1);
  return map;
}

/**
 * Remove an entire directive from the map.
 */
export function removeDirective(map, directive) {
  map.delete(directive);
  return map;
}

/**
 * Validate a CSP policy and return warnings.
 * @param {Map<string, string[]>} map
 * @returns {Array<{severity: string, directive: string, message: string}>}
 */
export function validate(map) {
  const warnings = [];

  // Missing default-src
  if (!map.has('default-src')) {
    warnings.push({
      severity: 'warning',
      directive: 'default-src',
      message: 'No default-src defined. Unspecified fetch directives will have no restrictions.',
    });
  }

  // Check for unsafe values
  for (const [directive, values] of map) {
    if (values.includes("'unsafe-inline'")) {
      warnings.push({
        severity: 'warning',
        directive,
        message: `'unsafe-inline' weakens CSP significantly. Consider using nonces or hashes instead.`,
      });
    }
    if (values.includes("'unsafe-eval'")) {
      warnings.push({
        severity: 'error',
        directive,
        message: `'unsafe-eval' allows code execution from strings (eval, Function, setTimeout). Avoid if possible.`,
      });
    }
    if (values.includes('*')) {
      warnings.push({
        severity: 'error',
        directive,
        message: `Wildcard '*' allows any source. This effectively disables CSP for this directive.`,
      });
    }
    if (values.some(v => v === 'http:')) {
      warnings.push({
        severity: 'warning',
        directive,
        message: `Allowing 'http:' scheme permits insecure resources.`,
      });
    }
    if (values.some(v => v === 'data:') && (directive.includes('script') || directive === 'default-src')) {
      warnings.push({
        severity: 'warning',
        directive,
        message: `'data:' in script directives can be used to inject arbitrary code.`,
      });
    }
  }

  // Missing recommended directives
  const recommended = ['object-src', 'base-uri', 'frame-ancestors'];
  for (const dir of recommended) {
    if (!map.has(dir)) {
      warnings.push({
        severity: 'info',
        directive: dir,
        message: `Consider adding '${dir}' for a more complete policy.`,
      });
    }
  }

  // object-src should be 'none'
  if (map.has('object-src') && !map.get('object-src').includes("'none'")) {
    warnings.push({
      severity: 'warning',
      directive: 'object-src',
      message: `Best practice: set object-src to 'none' to block plugins.`,
    });
  }

  // Unknown directives
  for (const [directive] of map) {
    if (!DIRECTIVES[directive]) {
      warnings.push({
        severity: 'info',
        directive,
        message: `Unknown directive '${directive}'.`,
      });
    }
  }

  return warnings;
}

/**
 * Calculate a security score (0–100) for a CSP policy.
 * @param {Map<string, string[]>} map
 * @returns {{score: number, grade: string, breakdown: object}}
 */
export function getSecurityScore(map) {
  let score = 0;
  const breakdown = {};

  // Has default-src (15 pts)
  if (map.has('default-src')) {
    const val = map.get('default-src');
    if (val.includes("'none'")) { score += 15; breakdown['default-src'] = 15; }
    else if (val.includes("'self'") && val.length === 1) { score += 12; breakdown['default-src'] = 12; }
    else if (val.includes("'self'")) { score += 8; breakdown['default-src'] = 8; }
    else { score += 3; breakdown['default-src'] = 3; }
  }

  // Has script-src without unsafe (20 pts)
  const scriptDir = map.get('script-src') || map.get('script-src-elem') || map.get('default-src');
  if (scriptDir) {
    let pts = 10;
    if (!scriptDir.includes("'unsafe-inline'")) pts += 5;
    if (!scriptDir.includes("'unsafe-eval'")) pts += 5;
    if (scriptDir.includes("'strict-dynamic'") || scriptDir.some(v => v.startsWith("'nonce-"))) pts += 3;
    score += Math.min(pts, 20);
    breakdown['script-src'] = Math.min(pts, 20);
  }

  // Has style-src (10 pts)
  if (map.has('style-src') || map.has('style-src-elem')) {
    score += 10; breakdown['style-src'] = 10;
  }

  // object-src 'none' (10 pts)
  if (map.has('object-src') && map.get('object-src').includes("'none'")) {
    score += 10; breakdown['object-src'] = 10;
  }

  // base-uri restricted (10 pts)
  if (map.has('base-uri')) {
    const val = map.get('base-uri');
    if (val.includes("'none'") || val.includes("'self'")) { score += 10; breakdown['base-uri'] = 10; }
    else { score += 5; breakdown['base-uri'] = 5; }
  }

  // frame-ancestors (10 pts)
  if (map.has('frame-ancestors')) {
    score += 10; breakdown['frame-ancestors'] = 10;
  }

  // form-action (5 pts)
  if (map.has('form-action')) {
    score += 5; breakdown['form-action'] = 5;
  }

  // upgrade-insecure-requests (5 pts)
  if (map.has('upgrade-insecure-requests')) {
    score += 5; breakdown['upgrade-insecure-requests'] = 5;
  }

  // No wildcards anywhere (5 pts)
  let hasWildcard = false;
  for (const [, values] of map) {
    if (values.includes('*')) { hasWildcard = true; break; }
  }
  if (!hasWildcard && map.size > 0) {
    score += 5; breakdown['no-wildcards'] = 5;
  }

  // connect-src defined (5 pts)
  if (map.has('connect-src')) {
    score += 5; breakdown['connect-src'] = 5;
  }

  score = Math.min(score, 100);
  let grade;
  if (score >= 90) grade = 'A+';
  else if (score >= 80) grade = 'A';
  else if (score >= 70) grade = 'B';
  else if (score >= 55) grade = 'C';
  else if (score >= 40) grade = 'D';
  else grade = 'F';

  return { score, grade, breakdown };
}

/**
 * Extract the origin from a URL string.
 * @param {string} url
 * @returns {string} The origin (e.g., "https://cdn.example.com")
 */
export function extractOrigin(url) {
  try {
    const u = new URL(url);
    return u.origin;
  } catch {
    // Handle special CSP values
    if (url === 'inline' || url === 'eval' || url === 'self') return url;
    if (url.startsWith('data:')) return 'data:';
    if (url.startsWith('blob:')) return 'blob:';
    return url;
  }
}

/**
 * Format policy for different server configs and modern web frameworks.
 * @param {Map<string, string[]>} map
 * @param {string} format - 'header' | 'nginx' | 'apache' | 'caddy' | 'meta' | 'cloudflare' | 'nextjs' | 'express' | 'json'
 * @param {object} [options]
 * @param {boolean} [options.lean=false] - If true, minimizes redundant default-src directives.
 */
export function formatForServer(map, format = 'header', options = {}) {
  const targetMap = options.lean ? minimizePolicy(map) : map;
  const policyStr = serialize(targetMap);
  switch (format) {
    case 'nginx':
      return `add_header Content-Security-Policy "${policyStr}" always;`;
    case 'apache':
      return `Header always set Content-Security-Policy "${policyStr}"`;
    case 'caddy':
      return `header Content-Security-Policy "${policyStr}"`;
    case 'meta':
      return `<meta http-equiv="Content-Security-Policy" content="${policyStr}">`;
    case 'cloudflare':
      return `/*\n  Content-Security-Policy: ${policyStr}`;
    case 'nextjs': {
      const sanitized = policyStr.replace(/\s{2,}/g, ' ').trim();
      return `// next.config.js\nmodule.exports = {\n  async headers() {\n    return [\n      {\n        source: '/(.*)',\n        headers: [\n          {\n            key: 'Content-Security-Policy',\n            value: "${sanitized}",\n          },\n        ],\n      },\n    ];\n  },\n};`;
    }
    case 'express': {
      const directivesObj = {};
      for (const [k, v] of targetMap) {
        directivesObj[k] = v;
      }
      return `// Express.js with Helmet\napp.use(\n  helmet.contentSecurityPolicy({\n    directives: ${JSON.stringify(directivesObj, null, 6)}\n  })\n);`;
    }
    case 'json': {
      const obj = {};
      for (const [k, v] of targetMap) obj[k] = v;
      return JSON.stringify(obj, null, 2);
    }
    case 'header':
    default:
      return `Content-Security-Policy: ${policyStr}`;
  }
}

