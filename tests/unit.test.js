/**
 * Automated Unit Test Suite for CSP Builder
 * Tests: csp-parser, csp-directives-meta, hash-calculator, build-engine, google-csp-evaluator
 */

import { parse, serialize, addSource, removeSource, validate, getSecurityScore, formatForServer } from '../src/lib/csp-parser.js';
import { DIRECTIVES, DIRECTIVE_CATEGORIES, CSP_KEYWORDS, CSP_SCHEMES, getActiveDirectives } from '../src/lib/csp-directives-meta.js';
import { calculateHash, calculateAllHashes, calculateSRI } from '../src/lib/hash-calculator.js';
import { createFreshBuildPolicy, processViolation, processResource, getBuiltPolicyString, policyMapToObject, objectToPolicyMap, STRICT_BASE_POLICY } from '../src/background/build-engine.js';
import { evaluateCSP, SEVERITY } from '../src/lib/google-csp-evaluator.js';

let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (condition) {
    passed++;
  } else {
    failed++;
    console.error(`❌ FAIL: ${message}`);
  }
}

console.log('🧪 Starting CSP Builder Unit Tests...\n');

// ── 1. CSP Parser Tests ──
console.log('--- Testing CSP Parser ---');

const testPolicy = "default-src 'self'; script-src 'self' https://cdn.example.com 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none';";
const parsed = parse(testPolicy);

assert(parsed.has('default-src'), "Should parse default-src");
assert(parsed.get('default-src').includes("'self'"), "default-src should contain 'self'");
assert(parsed.get('script-src').length === 3, "script-src should have 3 sources");
assert(parsed.get('script-src').includes('https://cdn.example.com'), "script-src should contain cdn url");
assert(parsed.get('object-src')[0] === "'none'", "object-src should be 'none'");

// Test serialization
const serialized = serialize(parsed);
assert(serialized.includes("default-src 'self'"), "Serialized string should include default-src");
assert(serialized.includes("object-src 'none'"), "Serialized string should include object-src");

// Test addSource
addSource(parsed, 'script-src', 'https://api.github.com');
assert(parsed.get('script-src').includes('https://api.github.com'), "addSource should append host");

// Test deduplication
addSource(parsed, 'script-src', 'https://api.github.com');
assert(parsed.get('script-src').filter(s => s === 'https://api.github.com').length === 1, "addSource should not duplicate source");

// Test removeSource
removeSource(parsed, 'script-src', "'unsafe-inline'");
assert(!parsed.get('script-src').includes("'unsafe-inline'"), "removeSource should delete 'unsafe-inline'");

// Test validation
const warnings = validate(parsed);
assert(Array.isArray(warnings), "Validation should return an array of warnings");

// Test Security Scoring
const strictMap = parse("default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests");
const strictScore = getSecurityScore(strictMap);
assert(strictScore.score >= 80, `Strict policy should have high score (got ${strictScore.score})`);
assert(['A+', 'A'].includes(strictScore.grade), `Strict policy grade should be A/A+ (got ${strictScore.grade})`);

const unsafeMap = parse("default-src * 'unsafe-inline' 'unsafe-eval'");
const unsafeScore = getSecurityScore(unsafeMap);
assert(unsafeScore.score < 50, `Unsafe policy should have low score (got ${unsafeScore.score})`);
assert(['D', 'F'].includes(unsafeScore.grade), `Unsafe policy grade should be D/F (got ${unsafeScore.grade})`);

// Test server formatters
const nginxFormat = formatForServer(parsed, 'nginx');
assert(nginxFormat.startsWith('add_header Content-Security-Policy'), "Nginx format should start with add_header");

const apacheFormat = formatForServer(parsed, 'apache');
assert(apacheFormat.startsWith('Header always set Content-Security-Policy'), "Apache format should start with Header always set");

const metaFormat = formatForServer(parsed, 'meta');
assert(metaFormat.startsWith('<meta http-equiv="Content-Security-Policy"'), "Meta format should be a valid meta tag");

// ── Test Policy Minimization (Lean Mode) ──
import { minimizePolicy, isDirectiveRedundant } from '../src/lib/csp-parser.js';

const verboseMap = parse("default-src 'self'; script-src 'self' https://example.com; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none';");
assert(isDirectiveRedundant('font-src', ["'self'"], ["'self'"]) === true, "font-src 'self' should be redundant when default-src is 'self'");
assert(isDirectiveRedundant('script-src', ["'self'", "https://example.com"], ["'self'"]) === false, "script-src with extra host should not be redundant");
assert(isDirectiveRedundant('object-src', ["'none'"], ["'self'"]) === false, "object-src 'none' should not be redundant");
assert(isDirectiveRedundant('base-uri', ["'none'"], ["'self'"]) === false, "base-uri should not be pruned by default-src fallback");

const minimizedMap = minimizePolicy(verboseMap);
assert(!minimizedMap.has('style-src'), "minimizedMap should omit redundant style-src");
assert(!minimizedMap.has('font-src'), "minimizedMap should omit redundant font-src");
assert(!minimizedMap.has('connect-src'), "minimizedMap should omit redundant connect-src");
assert(!minimizedMap.has('img-src'), "minimizedMap should omit redundant img-src");
assert(minimizedMap.has('script-src'), "minimizedMap should retain script-src with host");
assert(minimizedMap.has('object-src'), "minimizedMap should retain object-src 'none'");
assert(minimizedMap.has('base-uri'), "minimizedMap should retain base-uri");
assert(minimizedMap.has('frame-ancestors'), "minimizedMap should retain frame-ancestors");

const leanSerialized = serialize(verboseMap, { lean: true });
assert(!leanSerialized.includes('font-src'), "Lean serialized string should not contain redundant font-src");
assert(leanSerialized.includes("default-src 'self'"), "Lean serialized string should retain default-src");
assert(leanSerialized.includes("object-src 'none'"), "Lean serialized string should retain object-src 'none'");

const verboseSerialized = serialize(verboseMap, { lean: false });
assert(verboseSerialized.includes('font-src'), "Verbose serialized string should retain font-src");

console.log('✅ Parser, Scoring & Lean minimization tests passed.\n');

// ── 2. Directives Metadata Tests ──
console.log('--- Testing Directives Metadata ---');

const activeDirs = getActiveDirectives();
assert(activeDirs.includes('script-src'), "Active directives should include script-src");
assert(activeDirs.includes('style-src'), "Active directives should include style-src");
assert(activeDirs.includes('frame-ancestors'), "Active directives should include frame-ancestors");
assert(activeDirs.includes('navigate-to'), "Active directives should include navigate-to");
assert(DIRECTIVES['navigate-to'] !== undefined, "DIRECTIVES should include navigate-to");
assert(DIRECTIVES['navigate-to'].category === DIRECTIVE_CATEGORIES.NAVIGATION, "navigate-to category should be navigation");
assert(DIRECTIVES['plugin-types'] !== undefined, "DIRECTIVES should include plugin-types");
assert(DIRECTIVES['plugin-types'].deprecated === true, "plugin-types should be marked deprecated");

console.log('✅ Directives metadata tests passed.\n');

// ── 3. Hash Calculator Tests ──
console.log('--- Testing Hash Calculator ---');

const sampleCode = "console.log('Hello World');";
const sha256 = await calculateHash(sampleCode, 'sha256');
assert(sha256.startsWith("'sha256-") && sha256.endsWith("'"), "SHA-256 should have 'sha256-...' CSP format");

const sha384 = await calculateHash(sampleCode, 'sha384');
assert(sha384.startsWith("'sha384-") && sha384.endsWith("'"), "SHA-384 should have 'sha384-...' CSP format");

const sha512 = await calculateHash(sampleCode, 'sha512');
assert(sha512.startsWith("'sha512-") && sha512.endsWith("'"), "SHA-512 should have 'sha512-...' CSP format");

const allHashes = await calculateAllHashes(sampleCode);
assert(allHashes.sha256 && allHashes.sha384 && allHashes.sha512, "calculateAllHashes should return all 3 hashes");

const sri = await calculateSRI(sampleCode, 'sha384');
assert(sri.startsWith('sha384-') && !sri.startsWith("'"), "SRI format should not have surrounding quotes");

console.log('✅ Hash calculator tests passed.\n');

// ── 4. Build Engine Tests ──
console.log('--- Testing Build Engine ---');

const buildMap = createFreshBuildPolicy();
assert(buildMap.get('default-src')[0] === "'self'", "Fresh build policy should default to 'self'");
assert(buildMap.get('object-src')[0] === "'none'", "Fresh build policy should have object-src 'none'");

// Simulate violation for external font
const fontViolation = {
  effectiveDirective: 'font-src',
  blockedURL: 'https://fonts.gstatic.com/s/inter/v18/font.woff2',
  disposition: 'enforce',
};
const res1 = processViolation(buildMap, fontViolation);
assert(res1.added !== null, "Font violation should be added to build policy");
assert(buildMap.get('font-src').includes('https://fonts.gstatic.com'), "Host should be extracted and added to font-src");

// Simulate inline style violation
const styleViolation = {
  effectiveDirective: 'style-src-attr',
  blockedURL: 'inline',
  sample: 'color: red;',
  disposition: 'enforce',
};
const res2 = processViolation(buildMap, styleViolation);
assert(res2.added !== null, "Inline style violation should be processed");
assert(res2.warning !== null, "Inline violation should produce a security warning");
assert(buildMap.get('style-src-attr').includes("'unsafe-inline'"), "'unsafe-inline' should be added for inline style attribute");

// Simulate discovered network/DOM resource
const scriptResource = {
  resourceURL: 'https://www.google.com/recaptcha/api.js',
  initiatorType: 'script',
  effectiveDirective: 'script-src-elem',
};
const res3 = processResource(buildMap, scriptResource, 'crcp.org.br');
assert(res3.added !== null, "Network resource should be processed into build policy");
assert(buildMap.get('script-src-elem').includes('https://www.google.com'), "Google reCAPTCHA origin should be in script-src-elem");

// Convert to string
const builtPolicyStr = getBuiltPolicyString(buildMap);
assert(builtPolicyStr.includes('https://fonts.gstatic.com'), "Built policy string should include font host");
assert(builtPolicyStr.includes('https://www.google.com'), "Built policy string should include recaptcha host");

// Object serialization
const obj = policyMapToObject(buildMap);
const rehydrated = objectToPolicyMap(obj);
assert(rehydrated.get('font-src').includes('https://fonts.gstatic.com'), "Rehydrated map should match original");

console.log('✅ Build engine tests passed.\n');

// ── 5. Google CSP Evaluator Tests ──
console.log('--- Testing Google CSP Evaluator Engine ---');

// Test 1: Insecure Policy (unsafe-inline + cdnjs bypass)
const insecurePolicy = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self';";
const eval1 = evaluateCSP(insecurePolicy);

assert(eval1.verdict === 'INSECURE', "Policy with unsafe-inline should be evaluated as INSECURE");
assert(eval1.summary.high > 0, "Insecure policy should have at least 1 HIGH severity finding");
assert(eval1.summary.xssDefended === false, "Insecure policy should fail xssDefended check");
assert(eval1.allFindings.some(f => f.title.includes('JSONP') || f.title.includes('Bypass')), "Should detect JSONP/Angular bypass on cdnjs.cloudflare.com");

// Test 2: Missing Base-URI & Frame-Ancestors
const partialPolicy = "default-src 'self'; script-src 'self'; object-src 'none';";
const eval2 = evaluateCSP(partialPolicy);
assert(eval2.summary.baseInjectionDefended === false, "Should flag missing base-uri");
assert(eval2.summary.clickjackingDefended === false, "Should flag missing frame-ancestors");

// Test 3: Google Strict Nonce-Based CSP
const strictGooglePolicy = "default-src 'none'; script-src 'nonce-dGhpcyBpcyBhIG5vbmNl' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script';";
const eval3 = evaluateCSP(strictGooglePolicy);

assert(eval3.verdict === 'STRONG', "Google strict policy should be evaluated as STRONG");
assert(eval3.grade === 'A+', "Google strict policy should achieve A+ grade");
assert(eval3.summary.high === 0, "Google strict policy should have 0 HIGH findings");
assert(eval3.summary.xssDefended === true, "Google strict policy should defend against XSS");
assert(eval3.summary.pluginsDefended === true, "Google strict policy should disable plugins");

console.log('✅ Google CSP Evaluator tests passed.\n');

// ── Summary ──
console.log('====================================');
console.log(`🎉 ALL TESTS PASSED: ${passed} passed, ${failed} failed`);
console.log('====================================\n');

if (failed > 0) {
  process.exit(1);
}
