/**
 * CSP Directives Metadata Catalog
 * Complete reference of all CSP directives with categories, descriptions, and valid values.
 */

export const DIRECTIVE_CATEGORIES = {
  FETCH: 'fetch',
  DOCUMENT: 'document',
  NAVIGATION: 'navigation',
  REPORTING: 'reporting',
  PROTOCOL: 'protocol',
};

export const CATEGORY_COLORS = {
  fetch: '#58a6ff',
  document: '#bc8cff',
  navigation: '#39d2c0',
  reporting: '#d29922',
  protocol: '#f0883e',
};

/**
 * Directives that fall back to default-src when not explicitly set.
 */
export const DEFAULT_SRC_FALLBACKS = [
  'script-src', 'script-src-elem', 'script-src-attr',
  'style-src', 'style-src-elem', 'style-src-attr',
  'img-src', 'font-src', 'connect-src', 'media-src',
  'object-src', 'frame-src', 'child-src', 'worker-src',
  'manifest-src', 'prefetch-src', 'fenced-frame-src',
];

/**
 * All valid CSP source keywords (must be single-quoted in the header).
 */
export const CSP_KEYWORDS = [
  "'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'",
  "'unsafe-hashes'", "'strict-dynamic'", "'report-sample'",
  "'wasm-unsafe-eval'", "'inline-speculation-rules'",
];

/**
 * Valid scheme sources.
 */
export const CSP_SCHEMES = ['data:', 'blob:', 'mediastream:', 'filesystem:', 'https:', 'http:'];

/**
 * Complete directives catalog.
 */
export const DIRECTIVES = {
  // ── Fetch directives ──
  'default-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Fallback for other fetch directives when not explicitly defined.',
    deprecated: false,
    experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/default-src',
    acceptsKeywords: true,
    acceptsHosts: true,
    acceptsSchemes: true,
    acceptsNonces: true,
    acceptsHashes: true,
  },
  'script-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls which JavaScript sources can be loaded and executed.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: true, acceptsHashes: true,
  },
  'script-src-elem': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls which script elements can be loaded.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src-elem',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: true, acceptsHashes: true,
  },
  'script-src-attr': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls inline event handlers and script attributes.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src-attr',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: true, acceptsHashes: true,
  },
  'style-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls which CSS sources can be loaded.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/style-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: true, acceptsHashes: true,
  },
  'style-src-elem': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls which stylesheet elements can be loaded.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/style-src-elem',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: true, acceptsHashes: true,
  },
  'style-src-attr': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls inline style attributes.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/style-src-attr',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: true, acceptsHashes: true,
  },
  'img-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls which image sources can be loaded.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/img-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'font-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls which font sources can be loaded.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/font-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'connect-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Restricts URLs for fetch, XHR, WebSocket, and EventSource.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/connect-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'media-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls which audio/video sources can be loaded.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/media-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'object-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls plugin content (object, embed, applet). Best practice: set to none.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/object-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'frame-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls which URLs can be loaded into iframes.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'child-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls URLs for workers and embedded frame contents.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/child-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'worker-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls which URLs can be loaded as Worker/SharedWorker/ServiceWorker.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/worker-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'manifest-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls which manifest sources can be loaded.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/manifest-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'prefetch-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls prefetch/prerender resources.',
    deprecated: true, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/prefetch-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'fenced-frame-src': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Controls URLs for fenced frames.',
    deprecated: false, experimental: true,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/fenced-frame-src',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'trusted-types': {
    category: DIRECTIVE_CATEGORIES.FETCH,
    description: 'Restricts DOM sink function values via Trusted Types.',
    deprecated: false, experimental: true,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/trusted-types',
    acceptsKeywords: false, acceptsHosts: false, acceptsSchemes: false, acceptsNonces: false, acceptsHashes: false,
  },

  // ── Document directives ──
  'base-uri': {
    category: DIRECTIVE_CATEGORIES.DOCUMENT,
    description: 'Restricts URLs for the <base> element.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/base-uri',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'sandbox': {
    category: DIRECTIVE_CATEGORIES.DOCUMENT,
    description: 'Applies restrictions similar to iframe sandbox attribute.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/sandbox',
    acceptsKeywords: false, acceptsHosts: false, acceptsSchemes: false, acceptsNonces: false, acceptsHashes: false,
  },
  'require-trusted-types-for': {
    category: DIRECTIVE_CATEGORIES.DOCUMENT,
    description: 'Requires Trusted Types for DOM sinks.',
    deprecated: false, experimental: true,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/require-trusted-types-for',
    acceptsKeywords: false, acceptsHosts: false, acceptsSchemes: false, acceptsNonces: false, acceptsHashes: false,
  },
  'plugin-types': {
    category: DIRECTIVE_CATEGORIES.DOCUMENT,
    description: 'Restricts the set of plugins that can be embedded (deprecated).',
    deprecated: true, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/plugin-types',
    acceptsKeywords: false, acceptsHosts: false, acceptsSchemes: false, acceptsNonces: false, acceptsHashes: false,
  },

  // ── Navigation directives ──
  'form-action': {
    category: DIRECTIVE_CATEGORIES.NAVIGATION,
    description: 'Restricts URLs for form submission targets.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/form-action',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'frame-ancestors': {
    category: DIRECTIVE_CATEGORIES.NAVIGATION,
    description: 'Controls which parents can embed the page (anti-clickjacking).',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },
  'navigate-to': {
    category: DIRECTIVE_CATEGORIES.NAVIGATION,
    description: 'Restricts the URLs to which the document can navigate (links, window.location, forms).',
    deprecated: false, experimental: true,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/navigate-to',
    acceptsKeywords: true, acceptsHosts: true, acceptsSchemes: true, acceptsNonces: false, acceptsHashes: false,
  },

  // ── Reporting directives ──
  'report-uri': {
    category: DIRECTIVE_CATEGORIES.REPORTING,
    description: 'URI to send violation reports to (deprecated, use report-to).',
    deprecated: true, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/report-uri',
    acceptsKeywords: false, acceptsHosts: true, acceptsSchemes: false, acceptsNonces: false, acceptsHashes: false,
  },
  'report-to': {
    category: DIRECTIVE_CATEGORIES.REPORTING,
    description: 'Reporting group name for violation reports.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/report-to',
    acceptsKeywords: false, acceptsHosts: false, acceptsSchemes: false, acceptsNonces: false, acceptsHashes: false,
  },

  // ── Protocol directives ──
  'upgrade-insecure-requests': {
    category: DIRECTIVE_CATEGORIES.PROTOCOL,
    description: 'Upgrades all HTTP requests to HTTPS.',
    deprecated: false, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/upgrade-insecure-requests',
    acceptsKeywords: false, acceptsHosts: false, acceptsSchemes: false, acceptsNonces: false, acceptsHashes: false,
    noValue: true,
  },
  'block-all-mixed-content': {
    category: DIRECTIVE_CATEGORIES.PROTOCOL,
    description: 'Blocks loading of HTTP assets on HTTPS pages.',
    deprecated: true, experimental: false,
    mdnUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/block-all-mixed-content',
    acceptsKeywords: false, acceptsHosts: false, acceptsSchemes: false, acceptsNonces: false, acceptsHashes: false,
    noValue: true,
  },
};

/**
 * Returns an array of directive names by category.
 */
export function getDirectivesByCategory(category) {
  return Object.entries(DIRECTIVES)
    .filter(([, meta]) => meta.category === category)
    .map(([name]) => name);
}

/**
 * Returns all non-deprecated directive names.
 */
export function getActiveDirectives() {
  return Object.entries(DIRECTIVES)
    .filter(([, meta]) => !meta.deprecated)
    .map(([name]) => name);
}
