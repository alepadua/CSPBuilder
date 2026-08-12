/**
 * Google CSP Evaluator Engine (Integrated for CSP Builder)
 * Based on Google Information Security Engineering checks & bypass lists.
 * 
 * Implements:
 * 1. ScriptChecker (missing script-src, unsafe-inline, unsafe-eval, wildcards, data/blob URIs)
 * 2. BypassChecker (known JSONP endpoints, AngularJS sandbox escapes, CDN gadgets)
 * 3. ObjectChecker (missing object-src, plugin execution risks)
 * 4. BaseUriChecker (missing base-uri, base injection risks)
 * 5. FrameAncestorsChecker (clickjacking protection)
 * 6. TrustedTypesChecker (DOM XSS defense)
 * 7. DeprecatedChecker (CSP Level 3 deprecated directives)
 */

import { parse, serialize } from './csp-parser.js';

// ── Severity Constants (Matching Google CSP Evaluator) ──
export const SEVERITY = {
  HIGH: 'HIGH',       // Critical vulnerability (allows XSS / arbitrary script execution)
  MEDIUM: 'MEDIUM',   // Potential bypass / missing secondary defense (clickjacking, base injection)
  INFO: 'INFO',       // Best practice recommendation / notice
  SYNTAX: 'SYNTAX',   // Syntax error
  PASS: 'PASS',       // Directive meets high security standards
};

// ── Known JSONP / AngularJS / Gadget Bypass Domains Catalog (Google Official) ──
export const KNOWN_BYPASS_DOMAINS = [
  { domain: 'cdnjs.cloudflare.com', type: 'JSONP & Angular Library Host', description: 'Hosts outdated AngularJS libraries and JSONP endpoints allowing CSP bypass.' },
  { domain: 'cdn.jsdelivr.net', type: 'Angular & Library Host', description: 'Hosts AngularJS and client-side template libraries with sandbox escapes.' },
  { domain: 'unpkg.com', type: 'Package CDN Host', description: 'Allows hosting arbitrary user-uploaded npm packages that can bypass script whitelists.' },
  { domain: 'ajax.googleapis.com', type: 'JSONP & Angular Host', description: 'Hosts AngularJS libraries and Google JSONP services allowing script execution.' },
  { domain: 'googleapis.com', type: 'JSONP Endpoint Host', description: 'Contains JSONP endpoints (translate, maps, etc.) allowing arbitrary callback execution.' },
  { domain: 'google.com', type: 'JSONP Endpoint Host', description: 'Contains JSONP endpoints (e.g. /complete/search, /maps/vt, feedback) executing callbacks.' },
  { domain: 'google-analytics.com', type: 'GTM / JSONP Host', description: 'Hosts GTM and analytics endpoints allowing script execution when eval is enabled.' },
  { domain: 'googletagmanager.com', type: 'GTM Host', description: 'Google Tag Manager endpoints can execute arbitrary scripts.' },
  { domain: 'googleadservices.com', type: 'Conversion JSONP Host', description: 'Contains Google Ad conversion JSONP callbacks.' },
  { domain: 'doubleclick.net', type: 'Ad JSONP Host', description: 'Contains DoubleClick JSONP endpoints.' },
  { domain: 'yandex.ru', type: 'JSONP Endpoint Host', description: 'Hosts Yandex JSONP endpoints allowing arbitrary callbacks.' },
  { domain: 'yastatic.net', type: 'Angular / Script Host', description: 'Hosts AngularJS libraries susceptible to sandbox escapes.' },
  { domain: 'vk.com', type: 'JSONP & Flash Host', description: 'Contains VKontakte JSONP endpoints and legacy flash objects.' },
  { domain: 'facebook.com', type: 'JSONP Endpoint Host', description: 'Contains Facebook Graph API JSONP endpoints.' },
  { domain: 'twitter.com', type: 'JSONP Endpoint Host', description: 'Contains Twitter syndication JSONP endpoints.' },
  { domain: 'youtube.com', type: 'JSONP Endpoint Host', description: 'Contains YouTube JSONP endpoints.' },
  { domain: 'vimeo.com', type: 'JSONP Endpoint Host', description: 'Contains Vimeo oEmbed JSONP endpoints.' },
  { domain: 'mapbox.com', type: 'JSONP Tile Host', description: 'Contains Mapbox grid JSONP endpoints.' },
  { domain: 'disqus.com', type: 'JSONP Endpoint Host', description: 'Contains Disqus ping JSONP endpoints.' },
  { domain: 'baidu.com', type: 'JSONP Endpoint Host', description: 'Contains Baidu Map / Search JSONP endpoints.' },
  { domain: 'alicdn.com', type: 'JSONP / Script Host', description: 'Hosts Alibaba JSONP and script endpoints.' },
  { domain: 'taobao.com', type: 'JSONP Endpoint Host', description: 'Hosts Taobao suggestion JSONP endpoints.' },
  { domain: 'raw.githubusercontent.com', type: 'Arbitrary Content Host', description: 'Serves user-controlled raw code files.' },
  { domain: 'fastly.net', type: 'CDN Host', description: 'Hosts client-side template libraries with sandbox escapes.' },
  { domain: 'akamaihd.net', type: 'CDN Host', description: 'Hosts AngularJS and script libraries.' },
];

/**
 * Evaluates a CSP policy using Google CSP Evaluator rules.
 * @param {string | Map<string, string[]>} input - CSP header string or parsed Map
 * @returns {object} Full evaluation result
 */
export function evaluateCSP(input) {
  const map = typeof input === 'string' ? parse(input) : new Map(input);
  const rawPolicy = typeof input === 'string' ? input : serialize(map);

  const findings = [];
  const directiveEvaluations = [];

  // Determine effective script & object directives
  const scriptDirectives = getEffectiveScriptDirectives(map);
  const objectValues = map.get('object-src') || (map.has('default-src') ? map.get('default-src') : null);
  const baseUriValues = map.get('base-uri') || null;
  const frameAncestorsValues = map.get('frame-ancestors') || null;

  // ── 1. Script Directive Checks ──
  checkScriptDirectives(map, scriptDirectives, findings);

  // ── 2. Object Directive Checks ──
  checkObjectDirective(map, objectValues, findings);

  // ── 3. Base-URI Directive Checks ──
  checkBaseUri(map, baseUriValues, findings);

  // ── 4. Frame-Ancestors Checks ──
  checkFrameAncestors(map, frameAncestorsValues, findings);

  // ── 5. Trusted Types & Modern Primitives Checks ──
  checkModernPrimitives(map, findings);

  // ── 6. Deprecated Directives Checks ──
  checkDeprecatedDirectives(map, findings);

  // ── Group findings by directive ──
  const allDirectives = new Set([...map.keys(), 'script-src', 'object-src', 'base-uri', 'frame-ancestors']);
  
  for (const dir of allDirectives) {
    const dirFindings = findings.filter(f => f.directive === dir);
    const values = map.get(dir) || [];
    
    let maxSeverity = SEVERITY.PASS;
    if (dirFindings.some(f => f.severity === SEVERITY.HIGH)) maxSeverity = SEVERITY.HIGH;
    else if (dirFindings.some(f => f.severity === SEVERITY.MEDIUM)) maxSeverity = SEVERITY.MEDIUM;
    else if (dirFindings.some(f => f.severity === SEVERITY.INFO)) maxSeverity = SEVERITY.INFO;

    if (map.has(dir) || dirFindings.length > 0) {
      directiveEvaluations.push({
        directive: dir,
        values,
        severity: maxSeverity,
        findings: dirFindings,
      });
    }
  }

  // Calculate overall verdict
  const highCount = findings.filter(f => f.severity === SEVERITY.HIGH).length;
  const mediumCount = findings.filter(f => f.severity === SEVERITY.MEDIUM).length;
  const infoCount = findings.filter(f => f.severity === SEVERITY.INFO).length;

  let verdict = 'STRONG';
  let grade = 'A';
  let score = 100;

  if (highCount > 0) {
    verdict = 'INSECURE';
    score = Math.max(20, 100 - highCount * 30 - mediumCount * 10);
    grade = score >= 50 ? 'D' : 'F';
  } else if (mediumCount > 0) {
    verdict = 'MEDIUM';
    score = Math.max(55, 100 - mediumCount * 15);
    grade = score >= 80 ? 'B' : 'C';
  } else {
    verdict = 'STRONG';
    score = map.has('require-trusted-types-for') || hasStrictDynamicWithNonce(map) ? 100 : 95;
    grade = 'A+';
  }

  const xssDefended = highCount === 0 && !hasUnsafeInlineWithoutNonce(map);
  const clickjackingDefended = map.has('frame-ancestors') && !map.get('frame-ancestors').includes('*');
  const baseInjectionDefended = map.has('base-uri') && (map.get('base-uri').includes("'none'") || map.get('base-uri').includes("'self'"));
  const pluginsDefended = map.has('object-src') && map.get('object-src').includes("'none'");

  return {
    rawPolicy,
    policyMap: map,
    verdict,
    score,
    grade,
    summary: {
      high: highCount,
      medium: mediumCount,
      info: infoCount,
      xssDefended,
      clickjackingDefended,
      baseInjectionDefended,
      pluginsDefended,
    },
    directiveEvaluations,
    allFindings: findings,
  };
}

// ── Checkers Implementation ──

function getEffectiveScriptDirectives(map) {
  if (map.has('script-src')) return { name: 'script-src', values: map.get('script-src') };
  if (map.has('script-src-elem')) return { name: 'script-src-elem', values: map.get('script-src-elem') };
  if (map.has('default-src')) return { name: 'default-src', values: map.get('default-src') };
  return null;
}

function checkScriptDirectives(map, scriptDir, findings) {
  if (!scriptDir) {
    findings.push({
      directive: 'script-src',
      severity: SEVERITY.HIGH,
      title: 'Missing script-src and default-src',
      description: 'Neither script-src nor default-src is specified. This allows arbitrary script execution from any source, rendering the policy ineffective against XSS.',
      recommendation: 'Add a strict script-src directive using nonces, hashes, or trusted origins.',
      value: null,
    });
    return;
  }

  const values = scriptDir.values || [];
  const hasNonce = values.some(v => v.startsWith("'nonce-"));
  const hasHash = values.some(v => v.startsWith("'sha256-") || v.startsWith("'sha384-") || v.startsWith("'sha512-"));
  const hasStrictDynamic = values.includes("'strict-dynamic'");

  // 1. unsafe-inline check
  if (values.includes("'unsafe-inline'")) {
    if (!hasNonce && !hasHash) {
      findings.push({
        directive: scriptDir.name,
        severity: SEVERITY.HIGH,
        title: "'unsafe-inline' enables XSS",
        description: "'unsafe-inline' allows the execution of unsafe in-page scripts and event handlers, effectively disabling XSS protection.",
        recommendation: "Remove 'unsafe-inline' and use cryptographic nonces (e.g. 'nonce-...') or hashes.",
        value: "'unsafe-inline'",
      });
    } else {
      findings.push({
        directive: scriptDir.name,
        severity: SEVERITY.INFO,
        title: "'unsafe-inline' is ignored in modern browsers",
        description: "Because a nonce or hash is present, modern CSP Level 2/3 browsers will ignore 'unsafe-inline' (acting as fallback for older browsers).",
        recommendation: "Ensure backend generates a cryptographically random, single-use nonce on every page load.",
        value: "'unsafe-inline'",
      });
    }
  }

  // 2. unsafe-eval check
  if (values.includes("'unsafe-eval'")) {
    findings.push({
      directive: scriptDir.name,
      severity: SEVERITY.MEDIUM,
      title: "'unsafe-eval' allows string-to-code execution",
      description: "'unsafe-eval' allows code execution from strings via eval(), Function(), setTimeout(string), and window.execScript.",
      recommendation: "Refactor dynamic evaluations to use structured JSON parsing or native data structures instead of eval().",
      value: "'unsafe-eval'",
    });
  }

  // 3. Wildcard or scheme-only sources
  if (values.includes('*') || values.includes('http:') || values.includes('https:')) {
    findings.push({
      directive: scriptDir.name,
      severity: SEVERITY.HIGH,
      title: 'Wildcard or open scheme allows arbitrary scripts',
      description: "Using '*' or 'https:' as a script source allows loading scripts from any web server worldwide.",
      recommendation: "Replace wildcards with explicit domain origins or nonces with 'strict-dynamic'.",
      value: values.find(v => v === '*' || v === 'http:' || v === 'https:'),
    });
  }

  // 4. data: and blob: URIs
  if (values.includes('data:')) {
    findings.push({
      directive: scriptDir.name,
      severity: SEVERITY.HIGH,
      title: 'data: URI allows inline script injection',
      description: "data: URIs in script-src allow executing arbitrary script payloads via <script src='data:text/javascript,...'>.",
      recommendation: "Remove 'data:' from script-src directives.",
      value: 'data:',
    });
  }

  // 5. Bypass catalog / Whitelisted CDN checking
  if (!hasStrictDynamic) {
    for (const val of values) {
      for (const bypass of KNOWN_BYPASS_DOMAINS) {
        if (matchesDomain(val, bypass.domain)) {
          findings.push({
            directive: scriptDir.name,
            severity: SEVERITY.HIGH,
            title: `Known CSP Bypass on '${val}'`,
            description: `${bypass.domain} (${bypass.type}): ${bypass.description} An attacker can abuse JSONP or library gadgets to bypass CSP.`,
            recommendation: "Adopt nonce-based CSP with 'strict-dynamic' to ignore host whitelists.",
            value: val,
          });
          break;
        }
      }
    }
  } else {
    findings.push({
      directive: scriptDir.name,
      severity: SEVERITY.PASS,
      title: "'strict-dynamic' enabled",
      description: "'strict-dynamic' facilitates adopting CSP by automatically trusting dynamically created child scripts while ignoring insecure host whitelists.",
      recommendation: null,
      value: "'strict-dynamic'",
    });
  }
}

function checkObjectDirective(map, objectValues, findings) {
  if (!objectValues) {
    findings.push({
      directive: 'object-src',
      severity: SEVERITY.HIGH,
      title: 'Missing object-src allows plugin exploitation',
      description: "Missing object-src (and default-src) allows executing malicious Flash, Java applets, or PDF scripts via <object> and <embed> tags.",
      recommendation: "Set object-src 'none' to block plugin-based code execution.",
      value: null,
    });
  } else if (!objectValues.includes("'none'")) {
    findings.push({
      directive: 'object-src',
      severity: SEVERITY.MEDIUM,
      title: "object-src should be 'none'",
      description: "object-src allows loading plugin objects. Unless active plugin content is required, it should be completely disabled.",
      recommendation: "Set object-src 'none'.",
      value: objectValues.join(' '),
    });
  } else {
    findings.push({
      directive: 'object-src',
      severity: SEVERITY.PASS,
      title: "object-src is 'none'",
      description: "Plugin objects and applets are completely blocked.",
      recommendation: null,
      value: "'none'",
    });
  }
}

function checkBaseUri(map, baseUriValues, findings) {
  if (!baseUriValues) {
    findings.push({
      directive: 'base-uri',
      severity: SEVERITY.MEDIUM,
      title: 'Missing base-uri allows base tag hijacking',
      description: "Missing base-uri allows an attacker to inject <base href='https://attacker.com/'>, redirecting all relative script imports to an attacker-controlled server.",
      recommendation: "Set base-uri 'none' or base-uri 'self'.",
      value: null,
    });
  } else if (baseUriValues.includes('*') || baseUriValues.includes('http:') || baseUriValues.includes('https:')) {
    findings.push({
      directive: 'base-uri',
      severity: SEVERITY.MEDIUM,
      title: 'base-uri has open wildcard',
      description: "Wildcard in base-uri permits injecting arbitrary base targets.",
      recommendation: "Restrict base-uri to 'self' or 'none'.",
      value: baseUriValues.join(' '),
    });
  } else {
    findings.push({
      directive: 'base-uri',
      severity: SEVERITY.PASS,
      title: "base-uri is restricted",
      description: "Relative URL resolution cannot be hijacked via <base> injection.",
      recommendation: null,
      value: baseUriValues.join(' '),
    });
  }
}

function checkFrameAncestors(map, frameAncestorsValues, findings) {
  if (!frameAncestorsValues) {
    findings.push({
      directive: 'frame-ancestors',
      severity: SEVERITY.INFO,
      title: 'Missing frame-ancestors (Clickjacking defense)',
      description: "Missing frame-ancestors directive allows the page to be framed by arbitrary external websites, exposing users to UI redressing (clickjacking).",
      recommendation: "Add frame-ancestors 'none' (or frame-ancestors 'self') to prevent framing.",
      value: null,
    });
  } else if (frameAncestorsValues.includes('*')) {
    findings.push({
      directive: 'frame-ancestors',
      severity: SEVERITY.MEDIUM,
      title: 'frame-ancestors allows all framing (*)',
      description: "frame-ancestors * permits any website on the internet to embed this application inside an iframe.",
      recommendation: "Set frame-ancestors 'none' or specify trusted parent origins.",
      value: '*',
    });
  } else {
    findings.push({
      directive: 'frame-ancestors',
      severity: SEVERITY.PASS,
      title: "frame-ancestors is configured",
      description: "Framing is restricted, protecting against clickjacking.",
      recommendation: null,
      value: frameAncestorsValues.join(' '),
    });
  }
}

function checkModernPrimitives(map, findings) {
  if (map.has('require-trusted-types-for')) {
    findings.push({
      directive: 'require-trusted-types-for',
      severity: SEVERITY.PASS,
      title: 'Trusted Types enforced',
      description: "Enforcing Trusted Types locks down dangerous DOM XSS injection sinks (innerHTML, document.write, etc.).",
      recommendation: null,
      value: map.get('require-trusted-types-for').join(' '),
    });
  }

  if (map.has('upgrade-insecure-requests')) {
    findings.push({
      directive: 'upgrade-insecure-requests',
      severity: SEVERITY.PASS,
      title: 'HTTPS automatic upgrade enabled',
      description: "All HTTP subresources are automatically requested over secure HTTPS.",
      recommendation: null,
      value: '',
    });
  }
}

function checkDeprecatedDirectives(map, findings) {
  const deprecated = ['report-uri', 'reflected-xss', 'referrer', 'disown-opener', 'plugin-types'];
  for (const dep of deprecated) {
    if (map.has(dep)) {
      findings.push({
        directive: dep,
        severity: SEVERITY.INFO,
        title: `Deprecated directive '${dep}'`,
        description: `'${dep}' is deprecated in W3C Content Security Policy Level 3.`,
        recommendation: dep === 'report-uri' ? "Use the 'report-to' directive with Reporting-Endpoints header." : `Remove '${dep}'.`,
        value: map.get(dep).join(' '),
      });
    }
  }
}

// ── Helpers ──

function matchesDomain(source, targetDomain) {
  try {
    let clean = source.replace(/^[a-z]+:\/\//i, '').replace(/:\d+$/, '').replace(/\/.*$/, '');
    if (clean.startsWith('*.')) clean = clean.substring(2);
    return clean === targetDomain || clean.endsWith(`.${targetDomain}`);
  } catch {
    return source.includes(targetDomain);
  }
}

function hasUnsafeInlineWithoutNonce(map) {
  const s = map.get('script-src') || map.get('script-src-elem') || map.get('default-src');
  if (!s) return true;
  const hasNonce = s.some(v => v.startsWith("'nonce-") || v.startsWith("'sha"));
  return s.includes("'unsafe-inline'") && !hasNonce;
}

function hasStrictDynamicWithNonce(map) {
  const s = map.get('script-src') || map.get('script-src-elem') || map.get('default-src');
  if (!s) return false;
  return s.includes("'strict-dynamic'") && s.some(v => v.startsWith("'nonce-") || v.startsWith("'sha"));
}
